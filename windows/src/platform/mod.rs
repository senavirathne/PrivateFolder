//! The Windows parts behind the traits in `flow`, and the app's entry point.

pub mod account;
pub mod folders;
pub mod keys;
pub mod reader;
pub mod screen;
pub mod settings;
pub mod verify_window;

use crate::flow::{self, Outcome, Platform};
use crate::{folder_name, messages};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};

/// Runs the app and returns its exit code.
pub fn run() -> i32 {
    // File dialogs and opening the folder need COM on this thread.
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let screen = screen::WindowsScreen::new();
    let Ok(exe) = std::env::current_exe() else {
        screen.show(&messages::UNREADABLE_SETTINGS);
        return 1;
    };
    let exe = exe.to_string_lossy().into_owned();
    let settings = settings::ExeSettings::for_file(&exe);
    let installation = settings::ExeInstallation::for_file(&exe);
    let recent_items = folders::WindowsRecentItems::new(screen.owner());
    let platform = Platform {
        settings: &settings,
        installation: &installation,
        reader: &reader::WinBioReader,
        keys: &keys::TpmKeys,
        folders: &folders::WindowsFolders,
        recent_items: &recent_items,
        screen: &screen,
    };
    let mut random = [0u8; 16];
    let _ = getrandom::fill(&mut random);
    match flow::start(&platform, &folder_name::suggested_name(random)) {
        Outcome::Opened | Outcome::Exit => 0,
        Outcome::Failed(message) => {
            screen.show(&message);
            1
        }
    }
}

/// A null-terminated UTF-16 copy of `text`, for Windows calls that keep a pointer.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The text before the first null in a fixed-size UTF-16 buffer.
pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
