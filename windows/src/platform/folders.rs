//! The folder itself, opening it in File Explorer, and Recent Items.

use super::account::{current_user_sid, sid_string};
use super::screen;
use crate::flow::{Folders, OpenError, RecentItems};
use crate::messages::setup;
use std::io;
use windows::Win32::Foundation::{HLOCAL, HWND, LPARAM, LocalFree, WPARAM};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    SetFileAttributesW,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_DWORD, RRF_RT_REG_DWORD, RegGetValueW, RegSetKeyValueW};
use windows::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHARD_PIDL, SHAddToRecentDocs, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::{HWND_BROADCAST, SMTO_ABORTIFHUNG, SW_SHOWNORMAL, SendMessageTimeoutW, WM_SETTINGCHANGE};
use windows::core::{HSTRING, PCWSTR, w};

pub struct WindowsFolders;

fn attributes(path: &str) -> Option<u32> {
    let value = unsafe { GetFileAttributesW(&HSTRING::from(path)) };
    (value != INVALID_FILE_ATTRIBUTES).then_some(value)
}

impl Folders for WindowsFolders {
    fn is_folder(&self, path: &str) -> bool {
        attributes(path).is_some_and(|value| value & FILE_ATTRIBUTE_DIRECTORY.0 != 0)
    }

    fn is_hidden_folder(&self, path: &str) -> bool {
        attributes(path).is_some_and(|value| {
            value & FILE_ATTRIBUTE_DIRECTORY.0 != 0 && value & FILE_ATTRIBUTE_HIDDEN.0 != 0
        })
    }

    /// Creates the folder with access for this user only (and Windows itself), like the Mac
    /// app's 0700 folder, and hides it.
    fn create_hidden(&self, path: &str) -> io::Result<()> {
        let user = sid_string(&current_user_sid()?)?;
        let sddl = HSTRING::from(format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)"));
        unsafe {
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &mut descriptor, None)?;
            let security = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            let created = CreateDirectoryW(&HSTRING::from(path), Some(&raw const security));
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            created?;
            SetFileAttributesW(&HSTRING::from(path), FILE_ATTRIBUTE_HIDDEN)?;
        }
        Ok(())
    }

    fn open(&self, path: &str) -> Result<(), OpenError> {
        if !self.is_folder(path) {
            return Err(OpenError::Missing);
        }
        shell_open(path).map_err(|_| OpenError::Unavailable)
    }
}

/// Opens a folder in File Explorer, or a Settings page.
pub fn shell_open(target: &str) -> windows::core::Result<()> {
    let file = HSTRING::from(target);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // Finish before returning: the app exits right after.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("open"),
        lpFile: PCWSTR(file.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }
}

const ADVANCED: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced");
const EXPLORER: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer");

/// The settings behind Settings > Personalization > Start > "Show recommended files in
/// Start, recent files in File Explorer, and items in Jump Lists", and File Explorer's
/// "Show recently used files" and "Show frequently used folders".
pub const RECENT_ITEMS_SETTINGS: [(PCWSTR, PCWSTR); 3] =
    [(ADVANCED, w!("Start_TrackDocs")), (EXPLORER, w!("ShowRecent")), (EXPLORER, w!("ShowFrequent"))];

pub fn read_setting(key: PCWSTR, value: PCWSTR) -> Option<u32> {
    let mut data = 0u32;
    let mut size = size_of::<u32>() as u32;
    let result = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key, value, RRF_RT_REG_DWORD, None, Some((&raw mut data).cast()), Some(&raw mut size))
    };
    result.is_ok().then_some(data)
}

pub fn write_setting(key: PCWSTR, value: PCWSTR, data: u32) -> bool {
    let bytes = data.to_le_bytes();
    let result = unsafe {
        RegSetKeyValueW(HKEY_CURRENT_USER, key, value, REG_DWORD.0, Some(bytes.as_ptr().cast()), bytes.len() as u32)
    };
    result.is_ok()
}

pub struct WindowsRecentItems {
    owner: HWND,
}

impl WindowsRecentItems {
    pub fn new(owner: HWND) -> Self {
        WindowsRecentItems { owner }
    }
}

impl RecentItems for WindowsRecentItems {
    fn turn_off(&self) {
        let applied = RECENT_ITEMS_SETTINGS.iter().all(|&(key, value)| write_setting(key, value, 0));
        if !applied {
            screen::offer_settings(self.owner, setup::TURN_OFF_RECENT_ITEMS_TITLE, setup::TURN_OFF_RECENT_ITEMS_MANUALLY);
            return;
        }
        unsafe {
            // Clears the existing list, as turning the setting off in Settings does.
            SHAddToRecentDocs(SHARD_PIDL.0 as u32, None);
            // Tells File Explorer and Start that the setting changed.
            let _ = SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, WPARAM(0), LPARAM(0), SMTO_ABORTIFHUNG, 1000, None);
        }
    }
}
