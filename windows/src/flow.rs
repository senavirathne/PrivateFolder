//! What the app decides, mirroring the Mac app's start() and setup(). Each Windows part
//! sits behind a small trait so the decisions can be tested with fakes.

use crate::configuration::{self, InstallationIdentity, SavedConfiguration};
use crate::envelope::{self, KeyError, KeyWrapping};
use crate::fingerprints::{self, Enrollment};
use crate::folder_name;
use crate::messages::{self, Message, setup};
use std::io;

/// Settings saved on the app's own .exe.
pub trait SettingsStore {
    /// `None` only when nothing was ever saved; any other read failure is an error.
    fn load(&self) -> io::Result<Option<Vec<u8>>>;
    /// Saves `data` if the stored settings still equal `expected` (`None`: nothing stored).
    fn save(&self, data: &[u8], expected: Option<&[u8]>) -> io::Result<()>;
}

pub trait Installation {
    fn identity(&self) -> io::Result<InstallationIdentity>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReaderProblem {
    NoReader,
    /// Windows keeps the reader for its own sign-in (Enhanced Sign-in Security).
    Reserved,
    NoFingerprints,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verification {
    Matched(Enrollment),
    NotMatched,
    Cancelled,
    Failed,
}

pub trait FingerprintReader {
    /// Whether the reader can be used and this user has fingerprints on it.
    fn check(&self) -> Result<(), ReaderProblem>;
    /// This user's enrolled fingers.
    fn enrolled(&self) -> Result<Vec<Enrollment>, ReaderProblem>;
    /// Shows "Verify it's you" until this user's finger matches or the user gives up.
    fn verify(&self) -> Verification;
}

pub trait HardwareKeys {
    /// A new key in the security chip, and the name it is stored under.
    fn create(&self) -> Result<(String, Box<dyn KeyWrapping>), KeyError>;
    fn open(&self, name: &str) -> Result<Box<dyn KeyWrapping>, KeyError>;
    fn delete(&self, name: &str);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Missing,
    Unavailable,
}

pub trait Folders {
    fn is_folder(&self, path: &str) -> bool;
    fn is_hidden_folder(&self, path: &str) -> bool;
    fn create_hidden(&self, path: &str) -> io::Result<()>;
    fn open(&self, path: &str) -> Result<(), OpenError>;
}

pub trait RecentItems {
    fn turn_off(&self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Welcome {
    Cancel,
    ChooseExisting { turn_off_recent_items: bool },
    CreateNew { turn_off_recent_items: bool },
}

pub trait Screen {
    fn welcome(&self) -> Welcome;
    fn choose_existing_folder(&self) -> Option<String>;
    fn choose_new_folder(&self, suggested_name: &str) -> Option<String>;
}

pub struct Platform<'a> {
    pub settings: &'a dyn SettingsStore,
    pub installation: &'a dyn Installation,
    pub reader: &'a dyn FingerprintReader,
    pub keys: &'a dyn HardwareKeys,
    pub folders: &'a dyn Folders,
    pub recent_items: &'a dyn RecentItems,
    pub screen: &'a dyn Screen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Opened,
    Exit,
    Failed(Message),
}

pub fn start(platform: &Platform, suggested_name: &str) -> Outcome {
    let (Ok(installation), Ok(previous)) =
        (platform.installation.identity(), platform.settings.load())
    else {
        return Outcome::Failed(messages::UNREADABLE_SETTINGS);
    };
    // A fresh download has no settings. A copied, set-up app carries them along, so the
    // installation identity is still checked.
    let Some(previous) = previous else {
        return setup(platform, installation, None, suggested_name);
    };
    let Ok(configuration) = configuration::decode(&previous) else {
        return Outcome::Failed(messages::UNREADABLE_SETTINGS);
    };
    if configuration.installation != installation {
        return setup(platform, installation, Some(&previous), suggested_name);
    }
    open_saved_folder(platform, &configuration)
}

fn open_saved_folder(platform: &Platform, configuration: &SavedConfiguration) -> Outcome {
    if let Err(problem) = platform.reader.check() {
        return Outcome::Failed(reader_message(problem));
    }
    let key = match platform.keys.open(&configuration.key_name) {
        Ok(key) => key,
        Err(KeyError::NoHardware) => return Outcome::Failed(messages::NO_SECURITY_HARDWARE),
        Err(KeyError::Failed) => return Outcome::Failed(messages::UNREADABLE_SETTINGS),
    };
    let finger = match platform.reader.verify() {
        Verification::Matched(finger) => finger,
        Verification::NotMatched | Verification::Cancelled => return Outcome::Exit,
        Verification::Failed => return Outcome::Failed(messages::FINGERPRINT_FAILED),
    };
    // Adding or removing a fingerprint stops the app until it is set up again.
    let Ok(current) = platform.reader.enrolled() else {
        return Outcome::Failed(messages::FINGERPRINT_FAILED);
    };
    let saved = &configuration.fingerprints;
    if !fingerprints::unchanged(saved, &current) || !fingerprints::is_saved(saved, &finger) {
        return Outcome::Failed(messages::FINGERPRINTS_CHANGED);
    }
    match envelope::open(&configuration.envelope, key.as_ref()) {
        Ok(path) => open_folder(platform, &path),
        Err(_) => Outcome::Failed(messages::FINGERPRINT_FAILED),
    }
}

fn setup(
    platform: &Platform,
    installation: InstallationIdentity,
    previous: Option<&[u8]>,
    suggested_name: &str,
) -> Outcome {
    let (folder, create_new, turn_off_recent_items) = match platform.screen.welcome() {
        Welcome::Cancel => return Outcome::Exit,
        Welcome::ChooseExisting { turn_off_recent_items } => {
            let Some(folder) = platform.screen.choose_existing_folder() else {
                return Outcome::Exit;
            };
            if !platform.folders.is_hidden_folder(&folder) {
                return Outcome::Failed(setup::NOT_HIDDEN);
            }
            (folder, false, turn_off_recent_items)
        }
        Welcome::CreateNew { turn_off_recent_items } => {
            let Some(folder) = platform.screen.choose_new_folder(suggested_name) else {
                return Outcome::Exit;
            };
            if !folder_name::valid_folder_name(last_component(&folder)) {
                return Outcome::Failed(setup::INVALID_NAME);
            }
            (folder, true, turn_off_recent_items)
        }
    };
    if let Err(problem) = platform.reader.check() {
        return Outcome::Failed(reader_message(problem));
    }
    // As on the Mac, a cancelled or unmatched fingerprint during setup just exits.
    let Verification::Matched(finger) = platform.reader.verify() else {
        return Outcome::Exit;
    };
    let fingerprints = match platform.reader.enrolled() {
        Ok(enrolled) if fingerprints::is_saved(&enrolled, &finger) => enrolled,
        _ => return Outcome::Failed(setup::SETUP_FAILED),
    };
    let (key_name, key) = match platform.keys.create() {
        Ok(created) => created,
        Err(KeyError::NoHardware) => return Outcome::Failed(messages::NO_SECURITY_HARDWARE),
        Err(KeyError::Failed) => return Outcome::Failed(setup::SETUP_FAILED),
    };
    let new_setup = NewSetup { installation, key_name: &key_name, folder: &folder, create_new, fingerprints };
    if save_setup(platform, new_setup, key.as_ref(), previous).is_err() {
        platform.keys.delete(&key_name);
        return Outcome::Failed(setup::SETUP_FAILED);
    }
    // Before opening, so the folder never enters the recent lists.
    if turn_off_recent_items {
        platform.recent_items.turn_off();
    }
    open_folder(platform, &folder)
}

struct NewSetup<'a> {
    installation: InstallationIdentity,
    key_name: &'a str,
    folder: &'a str,
    create_new: bool,
    fingerprints: Vec<Enrollment>,
}

fn save_setup(
    platform: &Platform,
    new_setup: NewSetup,
    key: &dyn KeyWrapping,
    previous: Option<&[u8]>,
) -> Result<(), ()> {
    let sealed = envelope::seal(new_setup.folder, key).map_err(drop)?;
    // Check the hardware key can actually decrypt before saving anything.
    if envelope::open(&sealed, key).map_err(drop)? != new_setup.folder {
        return Err(());
    }
    if new_setup.create_new {
        platform.folders.create_hidden(new_setup.folder).map_err(drop)?;
    } else if !platform.folders.is_folder(new_setup.folder) {
        return Err(());
    }
    let configuration = SavedConfiguration::new(
        new_setup.installation,
        new_setup.key_name.to_string(),
        sealed,
        new_setup.fingerprints,
    );
    let data = configuration::encode(&configuration).map_err(drop)?;
    platform.settings.save(&data, previous).map_err(drop)
}

fn open_folder(platform: &Platform, path: &str) -> Outcome {
    match platform.folders.open(path) {
        Ok(()) => Outcome::Opened,
        Err(OpenError::Missing) => Outcome::Failed(messages::LOCATION_MISSING),
        Err(OpenError::Unavailable) => Outcome::Failed(messages::LOCATION_UNAVAILABLE),
    }
}

fn reader_message(problem: ReaderProblem) -> Message {
    match problem {
        ReaderProblem::NoReader => messages::NO_FINGERPRINT_READER,
        ReaderProblem::Reserved => messages::READER_RESERVED,
        ReaderProblem::NoFingerprints => messages::NO_FINGERPRINTS,
        ReaderProblem::Failed => messages::FINGERPRINT_FAILED,
    }
}

fn last_component(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const FOLDER: &str = r"C:\Users\me\.Work";
    const NEW_FOLDER: &str = r"C:\Users\me\.e3b0c442";

    fn installation(file: u8) -> InstallationIdentity {
        InstallationIdentity { volume: 1, file_id: vec![file; 16], created: 9 }
    }

    fn finger(slot: u8) -> Enrollment {
        Enrollment { sensor: "reader".into(), finger: slot }
    }

    struct Chip;

    impl KeyWrapping for Chip {
        fn wrap(&self, data_key: &[u8]) -> Result<Vec<u8>, KeyError> {
            Ok(data_key.iter().rev().copied().collect())
        }
        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, KeyError> {
            Ok(wrapped.iter().rev().copied().collect())
        }
    }

    /// One fake for every Windows part, recording what the app did.
    struct Fake {
        identity: InstallationIdentity,
        stored: RefCell<Option<Vec<u8>>>,
        unreadable_store: bool,
        saved_expected: RefCell<Option<Option<Vec<u8>>>>,
        reader: Result<(), ReaderProblem>,
        enrolled: RefCell<Vec<Enrollment>>,
        verification: Verification,
        key: Result<(), KeyError>,
        keys_created: Cell<u32>,
        keys_deleted: RefCell<Vec<String>>,
        hidden_folders: Vec<String>,
        missing_folders: Vec<String>,
        created: RefCell<Vec<String>>,
        welcome: Welcome,
        chosen: Option<String>,
        events: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                identity: installation(1),
                stored: RefCell::new(None),
                unreadable_store: false,
                saved_expected: RefCell::new(None),
                reader: Ok(()),
                enrolled: RefCell::new(vec![finger(1)]),
                verification: Verification::Matched(finger(1)),
                key: Ok(()),
                keys_created: Cell::new(0),
                keys_deleted: RefCell::new(Vec::new()),
                hidden_folders: vec![FOLDER.into()],
                missing_folders: Vec::new(),
                created: RefCell::new(Vec::new()),
                welcome: Welcome::ChooseExisting { turn_off_recent_items: true },
                chosen: Some(FOLDER.into()),
                events: RefCell::new(Vec::new()),
            }
        }

        /// A copy of the app that was set up for `FOLDER` with `fingers`.
        fn set_up(fingers: Vec<Enrollment>) -> Self {
            let fake = Fake::new();
            let configuration = SavedConfiguration::new(
                installation(1),
                "saved key".into(),
                envelope::seal(FOLDER, &Chip).unwrap(),
                fingers,
            );
            *fake.stored.borrow_mut() = Some(configuration::encode(&configuration).unwrap());
            fake
        }

        fn run(&self) -> Outcome {
            let platform = Platform {
                settings: self,
                installation: self,
                reader: self,
                keys: self,
                folders: self,
                recent_items: self,
                screen: self,
            };
            start(&platform, ".e3b0c442")
        }

        fn saved(&self) -> SavedConfiguration {
            configuration::decode(self.stored.borrow().as_ref().unwrap()).unwrap()
        }

        fn events(&self) -> Vec<String> {
            self.events.borrow().clone()
        }
    }

    impl SettingsStore for Fake {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            if self.unreadable_store {
                return Err(io::Error::other("unreadable"));
            }
            Ok(self.stored.borrow().clone())
        }
        fn save(&self, data: &[u8], expected: Option<&[u8]>) -> io::Result<()> {
            *self.saved_expected.borrow_mut() = Some(expected.map(<[u8]>::to_vec));
            *self.stored.borrow_mut() = Some(data.to_vec());
            self.events.borrow_mut().push("save".into());
            Ok(())
        }
    }

    impl Installation for Fake {
        fn identity(&self) -> io::Result<InstallationIdentity> {
            Ok(self.identity.clone())
        }
    }

    impl FingerprintReader for Fake {
        fn check(&self) -> Result<(), ReaderProblem> {
            self.reader
        }
        fn enrolled(&self) -> Result<Vec<Enrollment>, ReaderProblem> {
            Ok(self.enrolled.borrow().clone())
        }
        fn verify(&self) -> Verification {
            self.events.borrow_mut().push("verify".into());
            self.verification.clone()
        }
    }

    impl HardwareKeys for Fake {
        fn create(&self) -> Result<(String, Box<dyn KeyWrapping>), KeyError> {
            self.key?;
            self.keys_created.set(self.keys_created.get() + 1);
            Ok(("new key".into(), Box::new(Chip)))
        }
        fn open(&self, _name: &str) -> Result<Box<dyn KeyWrapping>, KeyError> {
            self.key?;
            Ok(Box::new(Chip))
        }
        fn delete(&self, name: &str) {
            self.keys_deleted.borrow_mut().push(name.into());
        }
    }

    impl Folders for Fake {
        fn is_folder(&self, path: &str) -> bool {
            !self.missing_folders.iter().any(|missing| missing == path)
        }
        fn is_hidden_folder(&self, path: &str) -> bool {
            self.hidden_folders.iter().any(|hidden| hidden == path)
        }
        fn create_hidden(&self, path: &str) -> io::Result<()> {
            self.created.borrow_mut().push(path.into());
            self.events.borrow_mut().push("create".into());
            Ok(())
        }
        fn open(&self, path: &str) -> Result<(), OpenError> {
            if self.missing_folders.iter().any(|missing| missing == path) {
                return Err(OpenError::Missing);
            }
            self.events.borrow_mut().push(format!("open {path}"));
            Ok(())
        }
    }

    impl RecentItems for Fake {
        fn turn_off(&self) {
            self.events.borrow_mut().push("turn off recent items".into());
        }
    }

    impl Screen for Fake {
        fn welcome(&self) -> Welcome {
            self.welcome
        }
        fn choose_existing_folder(&self) -> Option<String> {
            self.chosen.clone()
        }
        fn choose_new_folder(&self, suggested_name: &str) -> Option<String> {
            assert_eq!(suggested_name, ".e3b0c442");
            self.chosen.clone()
        }
    }

    // First launch and setup.

    #[test]
    fn first_launch_sets_up_an_existing_hidden_folder_and_opens_it() {
        let fake = Fake::new();
        assert_eq!(fake.run(), Outcome::Opened);
        let saved = fake.saved();
        assert_eq!(saved.installation, installation(1));
        assert_eq!(saved.fingerprints, vec![finger(1)]);
        assert_eq!(envelope::open(&saved.envelope, &Chip).unwrap(), FOLDER);
        assert_eq!(*fake.saved_expected.borrow(), Some(None));
        assert!(fake.created.borrow().is_empty());
    }

    #[test]
    fn setup_turns_off_recent_items_before_opening() {
        let fake = Fake::new();
        fake.run();
        assert_eq!(
            fake.events(),
            ["verify", "save", "turn off recent items", &format!("open {FOLDER}")]
        );
    }

    #[test]
    fn setup_leaves_recent_items_alone_when_unticked() {
        let mut fake = Fake::new();
        fake.welcome = Welcome::ChooseExisting { turn_off_recent_items: false };
        fake.run();
        assert!(!fake.events().contains(&"turn off recent items".to_string()));
    }

    #[test]
    fn setup_creates_a_new_hidden_folder_after_the_fingerprint() {
        let mut fake = Fake::new();
        fake.welcome = Welcome::CreateNew { turn_off_recent_items: true };
        fake.chosen = Some(NEW_FOLDER.into());
        assert_eq!(fake.run(), Outcome::Opened);
        assert_eq!(*fake.created.borrow(), [NEW_FOLDER]);
        assert_eq!(fake.events()[..2], ["verify", "create"]);
    }

    #[test]
    fn setup_refuses_a_folder_that_is_not_hidden() {
        let mut fake = Fake::new();
        fake.chosen = Some(r"C:\Users\me\Work".into());
        assert_eq!(fake.run(), Outcome::Failed(setup::NOT_HIDDEN));
        assert!(fake.stored.borrow().is_none());
    }

    #[test]
    fn setup_refuses_an_invalid_new_name() {
        let mut fake = Fake::new();
        fake.welcome = Welcome::CreateNew { turn_off_recent_items: true };
        fake.chosen = Some(r"C:\Users\me\CON".into());
        assert_eq!(fake.run(), Outcome::Failed(setup::INVALID_NAME));
    }

    #[test]
    fn cancelling_setup_exits_without_saving() {
        let mut fake = Fake::new();
        fake.welcome = Welcome::Cancel;
        assert_eq!(fake.run(), Outcome::Exit);
        assert!(fake.stored.borrow().is_none());

        let mut fake = Fake::new();
        fake.chosen = None;
        assert_eq!(fake.run(), Outcome::Exit);
        assert!(fake.stored.borrow().is_none());
    }

    #[test]
    fn setup_exits_quietly_when_the_fingerprint_does_not_match() {
        for verification in [Verification::Cancelled, Verification::NotMatched, Verification::Failed] {
            let mut fake = Fake::new();
            fake.welcome = Welcome::CreateNew { turn_off_recent_items: true };
            fake.chosen = Some(NEW_FOLDER.into());
            fake.verification = verification;
            assert_eq!(fake.run(), Outcome::Exit);
            assert!(fake.created.borrow().is_empty());
            assert!(fake.stored.borrow().is_none());
        }
    }

    #[test]
    fn setup_needs_a_usable_reader() {
        let mut fake = Fake::new();
        fake.reader = Err(ReaderProblem::Reserved);
        assert_eq!(fake.run(), Outcome::Failed(messages::READER_RESERVED));
        assert_eq!(fake.keys_created.get(), 0);
    }

    #[test]
    fn setup_needs_security_hardware() {
        let mut fake = Fake::new();
        fake.key = Err(KeyError::NoHardware);
        assert_eq!(fake.run(), Outcome::Failed(messages::NO_SECURITY_HARDWARE));
    }

    // Opening a set-up app.

    #[test]
    fn opens_the_folder_after_a_saved_fingerprint() {
        let fake = Fake::set_up(vec![finger(1)]);
        assert_eq!(fake.run(), Outcome::Opened);
        assert_eq!(fake.events(), ["verify", &format!("open {FOLDER}")]);
    }

    #[test]
    fn exits_quietly_when_cancelled_or_not_matched() {
        for verification in [Verification::Cancelled, Verification::NotMatched] {
            let mut fake = Fake::set_up(vec![finger(1)]);
            fake.verification = verification;
            assert_eq!(fake.run(), Outcome::Exit);
            assert_eq!(fake.events(), ["verify"]);
        }
    }

    #[test]
    fn reports_a_reader_failure_without_mentioning_the_folder() {
        let mut fake = Fake::set_up(vec![finger(1)]);
        fake.verification = Verification::Failed;
        assert_eq!(fake.run(), Outcome::Failed(messages::FINGERPRINT_FAILED));
    }

    #[test]
    fn stops_when_a_fingerprint_was_added() {
        let fake = Fake::set_up(vec![finger(1)]);
        *fake.enrolled.borrow_mut() = vec![finger(1), finger(2)];
        assert_eq!(fake.run(), Outcome::Failed(messages::FINGERPRINTS_CHANGED));
        assert_eq!(fake.events(), ["verify"]);
    }

    #[test]
    fn stops_when_a_fingerprint_was_removed() {
        let fake = Fake::set_up(vec![finger(1), finger(2)]);
        assert_eq!(fake.run(), Outcome::Failed(messages::FINGERPRINTS_CHANGED));
    }

    #[test]
    fn checks_the_reader_before_asking_for_a_finger() {
        for (problem, message) in [
            (ReaderProblem::NoReader, messages::NO_FINGERPRINT_READER),
            (ReaderProblem::Reserved, messages::READER_RESERVED),
            (ReaderProblem::NoFingerprints, messages::NO_FINGERPRINTS),
            (ReaderProblem::Failed, messages::FINGERPRINT_FAILED),
        ] {
            let mut fake = Fake::set_up(vec![finger(1)]);
            fake.reader = Err(problem);
            assert_eq!(fake.run(), Outcome::Failed(message));
            assert!(fake.events().is_empty());
        }
    }

    #[test]
    fn reports_a_missing_key_as_unreadable_settings() {
        let mut fake = Fake::set_up(vec![finger(1)]);
        fake.key = Err(KeyError::Failed);
        assert_eq!(fake.run(), Outcome::Failed(messages::UNREADABLE_SETTINGS));
        assert!(fake.events().is_empty());
    }

    #[test]
    fn reports_a_moved_folder_only_after_the_fingerprint() {
        let mut fake = Fake::set_up(vec![finger(1)]);
        fake.missing_folders = vec![FOLDER.into()];
        assert_eq!(fake.run(), Outcome::Failed(messages::LOCATION_MISSING));
        assert_eq!(fake.events(), ["verify"]);
    }

    #[test]
    fn reports_unreadable_settings() {
        let mut fake = Fake::new();
        fake.unreadable_store = true;
        assert_eq!(fake.run(), Outcome::Failed(messages::UNREADABLE_SETTINGS));
        let fake = Fake::new();
        *fake.stored.borrow_mut() = Some(b"garbage".to_vec());
        assert_eq!(fake.run(), Outcome::Failed(messages::UNREADABLE_SETTINGS));
    }

    // Copies of the app.

    #[test]
    fn a_copy_of_a_set_up_app_runs_setup_again() {
        let mut fake = Fake::set_up(vec![finger(1)]);
        let original = fake.stored.borrow().clone();
        fake.identity = installation(2);
        assert_eq!(fake.run(), Outcome::Opened);
        assert_eq!(fake.events()[0], "verify");
        assert_eq!(fake.saved().installation, installation(2));
        assert_eq!(*fake.saved_expected.borrow(), Some(original));
    }

    #[test]
    fn a_copy_never_deletes_the_original_copys_key() {
        let mut fake = Fake::set_up(vec![finger(1)]);
        fake.identity = installation(2);
        fake.run();
        assert!(fake.keys_deleted.borrow().is_empty());
    }
}
