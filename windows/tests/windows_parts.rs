//! Checks of the Windows parts that need a real Windows machine but no fingerprint reader.
//! They run in CI, the way the Mac build checks its settings attribute and Recent Items.

#![cfg(windows)]

use private_folder::configuration::InstallationIdentity;
use private_folder::flow::{Folders, HardwareKeys, Installation, SettingsStore};
use private_folder::platform::folders::{RECENT_ITEMS_SETTINGS, WindowsFolders, read_setting, write_setting};
use private_folder::platform::keys::TpmKeys;
use private_folder::platform::settings::{ExeInstallation, ExeSettings};
use std::path::{Path, PathBuf};

fn scratch(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("private-folder-tests-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    folder.join(name)
}

fn identity(path: &Path) -> InstallationIdentity {
    ExeInstallation::for_file(path.to_str().unwrap()).identity().unwrap()
}

#[test]
fn settings_live_on_the_running_exe() {
    // This test binary is running, like the app when it saves its settings.
    let exe = std::env::current_exe().unwrap();
    let settings = ExeSettings::for_file(exe.to_str().unwrap());
    assert_eq!(settings.load().unwrap(), None);
    settings.save(b"first", None).unwrap();
    assert_eq!(settings.load().unwrap().as_deref(), Some(&b"first"[..]));
    settings.save(b"second", Some(b"first")).unwrap();
    assert_eq!(settings.load().unwrap().as_deref(), Some(&b"second"[..]));
    // Saving over settings that changed meanwhile fails.
    assert!(settings.save(b"third", Some(b"first")).is_err());
    assert!(settings.save(b"third", None).is_err());
}

#[test]
fn a_copy_keeps_the_settings_but_gets_a_new_identity() {
    let original = scratch("original.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &original).unwrap();
    ExeSettings::for_file(original.to_str().unwrap()).save(b"set up", None).unwrap();
    let copy = scratch("copy.exe");
    std::fs::copy(&original, &copy).unwrap();
    let copied = ExeSettings::for_file(copy.to_str().unwrap()).load().unwrap();
    assert_eq!(copied.as_deref(), Some(&b"set up"[..]));
    assert_ne!(identity(&original), identity(&copy));
}

#[test]
fn renaming_keeps_the_identity() {
    let before = scratch("before.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &before).unwrap();
    let identity_before = identity(&before);
    let after = scratch("after.exe");
    std::fs::rename(&before, &after).unwrap();
    assert_eq!(identity(&after), identity_before);
}

#[test]
fn creates_a_hidden_folder() {
    let folder = scratch(".Work");
    let path = folder.to_str().unwrap();
    WindowsFolders.create_hidden(path).unwrap();
    assert!(WindowsFolders.is_folder(path));
    assert!(WindowsFolders.is_hidden_folder(path));
    let visible = scratch("Visible");
    std::fs::create_dir_all(&visible).unwrap();
    assert!(!WindowsFolders.is_hidden_folder(visible.to_str().unwrap()));
    // Only this user (and Windows itself) can open it; writing to it still works.
    std::fs::write(folder.join("note.txt"), b"hello").unwrap();
}

#[test]
fn recent_items_settings_can_be_turned_off_and_back() {
    for (key, value) in RECENT_ITEMS_SETTINGS {
        let before = read_setting(key, value);
        assert!(write_setting(key, value, 0));
        assert_eq!(read_setting(key, value), Some(0));
        assert!(write_setting(key, value, before.unwrap_or(1)));
    }
}

#[test]
fn tpm_key_round_trip_when_a_tpm_is_present() {
    match TpmKeys.create() {
        Ok((name, key)) => {
            let wrapped = key.wrap(&[9u8; 32]).unwrap();
            assert_eq!(key.unwrap(&wrapped).unwrap(), vec![9u8; 32]);
            drop(key);
            TpmKeys.delete(&name);
            assert!(TpmKeys.open(&name).is_err());
        }
        // Build machines may have no TPM; the device check covers real PCs.
        Err(error) => println!("no TPM here: {error:?}"),
    }
}
