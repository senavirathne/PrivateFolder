//! What someone else can see once the app is set up. Anyone can open the app, so nothing
//! here names it, and messages shown before a fingerprint matches give instructions only:
//! they never mention folders, files or locations.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub title: &'static str,
    pub details: &'static str,
}

/// The only text in the fingerprint window.
pub const VERIFY_TITLE: &str = "Verify it's you";
/// Shown in the fingerprint window after a touch that didn't match.
pub const TRY_AGAIN: &str = "Try again";

macro_rules! fresh_copy {
    () => {
        "To make a fresh copy, select this app in File Explorer and press Ctrl+C, then Ctrl+V."
    };
}

pub const NO_SECURITY_HARDWARE: Message = Message {
    title: "This PC doesn't have the security hardware this app needs.",
    details: "",
};
pub const UNREADABLE_SETTINGS: Message = Message {
    title: "This app can't read its settings.",
    details: "Download this app again and set it up.",
};
pub const NO_FINGERPRINT_READER: Message = Message {
    title: "No fingerprint reader is available.",
    details: "Connect or turn on your fingerprint reader, then try again.",
};
pub const READER_RESERVED: Message = Message {
    title: "This app can't use this PC's fingerprint reader.",
    details: "Windows keeps it for sign-in only while Enhanced sign-in security is on \
              (Settings > Accounts > Sign-in options).",
};
pub const NO_FINGERPRINTS: Message = Message {
    title: "No fingerprints are set up on this PC.",
    details: "Add one in Settings > Accounts > Sign-in options > Fingerprint recognition, \
              then try again.",
};
pub const FINGERPRINTS_CHANGED: Message = Message {
    title: "Fingerprints on this PC have changed.",
    details: concat!(
        "If you didn't change them, check Settings > Accounts > Sign-in options. ",
        "To keep using this app, replace it with a fresh copy and set it up again. ",
        fresh_copy!()
    ),
};
pub const FINGERPRINT_FAILED: Message = Message {
    title: "Fingerprint didn't work.",
    details: concat!(
        "Try again. If this keeps happening, replace this app with a fresh copy and set it up again. ",
        fresh_copy!()
    ),
};

// Shown only after a fingerprint matches.
pub const LOCATION_MISSING: Message = Message {
    title: "The saved location can't be found.",
    details: concat!(
        "If you moved or renamed it, put it back and try again. ",
        "Otherwise, replace this app with a fresh copy and set it up again. ",
        fresh_copy!()
    ),
};
pub const LOCATION_UNAVAILABLE: Message = Message {
    title: "The saved location couldn't be opened.",
    details: "Try again.",
};

pub const BEFORE_FINGERPRINT: [Message; 7] = [
    NO_SECURITY_HARDWARE,
    UNREADABLE_SETTINGS,
    NO_FINGERPRINT_READER,
    READER_RESERVED,
    NO_FINGERPRINTS,
    FINGERPRINTS_CHANGED,
    FINGERPRINT_FAILED,
];
pub const AFTER_FINGERPRINT: [Message; 2] = [LOCATION_MISSING, LOCATION_UNAVAILABLE];

/// Text shown only while setting up a fresh copy, so it may name the app and folders.
pub mod setup {
    use super::Message;

    pub const WELCOME_TITLE: &str = "Welcome to Private Folder";
    pub const WELCOME_TEXT: &str = "Choose an existing hidden folder or create a new folder. \
        Its location will be encrypted with a key kept in your PC's security chip. \
        Your files themselves will not be encrypted.\n\n\
        Turning off Recent Items stops File Explorer, Start and other apps from listing \
        recently opened folders and files on this PC. You can turn it back on in Settings.";
    pub const TURN_OFF_RECENT_ITEMS: &str = "Turn off Recent Items on this PC";
    pub const CHOOSE_EXISTING: &str = "Choose Existing Folder";
    pub const CREATE_NEW: &str = "Create New Folder";

    pub const CHOOSE_TITLE: &str = "Choose a hidden folder";
    pub const CHOOSE_BUTTON: &str = "Choose Folder";
    pub const CREATE_TITLE: &str = "Create your hidden folder";
    pub const CREATE_BUTTON: &str = "Create";
    pub const CREATE_NAME_LABEL: &str = "Folder name:";
    pub const CREATE_HINT: &str = "Keep the random name or type your own. Remember where you \
        create it: you'll need its location if you set this app up again.";

    pub const NOT_HIDDEN: Message = Message {
        title: "Choose an existing folder that is hidden.",
        details: "To hide a folder, right-click it, choose Properties, tick Hidden and click OK. \
                  Or choose Create New Folder instead.",
    };
    pub const INVALID_NAME: Message = Message {
        title: "Enter a valid folder name.",
        details: "",
    };
    pub const TURN_OFF_RECENT_ITEMS_TITLE: &str = "Turn off Recent Items";
    pub const TURN_OFF_RECENT_ITEMS_MANUALLY: &str = "Windows didn't let this app change this setting. \
        In Settings, go to Personalization > Start and turn off \"Show recommended files in Start, \
        recent files in File Explorer, and items in Jump Lists\".";
    pub const OPEN_SETTINGS: &str = "Open Settings";
    pub const NOT_NOW: &str = "Not Now";

    pub const SETUP_FAILED: Message = Message {
        title: "Setup couldn't finish.",
        details: "Make sure this app is in a folder you can change, such as Documents or Desktop, \
                  and the fingerprint reader is working, then try again.",
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(message: &Message) -> String {
        format!("{} {}", message.title, message.details).to_lowercase()
    }

    #[test]
    fn nothing_after_setup_names_the_app() {
        let shown = [VERIFY_TITLE.to_lowercase(), TRY_AGAIN.to_lowercase()]
            .into_iter()
            .chain(BEFORE_FINGERPRINT.iter().map(text))
            .chain(AFTER_FINGERPRINT.iter().map(text));
        for line in shown {
            assert!(!line.contains("private folder"), "names the app: {line}");
        }
    }

    #[test]
    fn nothing_before_a_fingerprint_mentions_folders_locations_or_hiding() {
        let shown = [VERIFY_TITLE.to_lowercase(), TRY_AGAIN.to_lowercase()]
            .into_iter()
            .chain(BEFORE_FINGERPRINT.iter().map(text));
        for line in shown {
            for word in ["folder", "location", "hidden"] {
                assert!(!line.contains(word), "mentions {word:?} before a fingerprint: {line}");
            }
        }
    }
}
