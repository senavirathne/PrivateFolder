//! Dialogs. Every dialog is owned by a hidden tool window, so none gets a taskbar button,
//! and none has a window title: after setup, nothing names the app.

use super::folders::shell_open;
use super::wide;
use crate::flow::{Screen, Welcome};
use crate::messages::{Message, setup};
use std::ffi::c_void;
use windows::Win32::Foundation::{E_FAIL, HWND};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree, IBindCtx};
use windows::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOG_COMMON_BUTTON_FLAGS, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TD_WARNING_ICON,
    TDCBF_CANCEL_BUTTON, TDCBF_OK_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION, TDF_VERIFICATION_FLAG_CHECKED,
    TaskDialogIndirect,
};
use windows::Win32::UI::Shell::{
    FILEOPENDIALOGOPTIONS, FOLDERID_Profile, FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM, FOS_FORCESHOWHIDDEN,
    FOS_NOCHANGEDIR, FOS_NOREADONLYRETURN, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, FileSaveDialog,
    IFileDialog, IFileDialogCustomize, IFileOpenDialog, IFileSaveDialog, IShellItem, KF_FLAG_DEFAULT,
    SHCreateItemFromParsingName, SHGetKnownFolderPath, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{CreateWindowExW, IDCANCEL, WS_EX_TOOLWINDOW, WS_POPUP};
use windows::core::{BOOL, GUID, HSTRING, Interface, PCWSTR, w};

const CHOOSE_EXISTING: i32 = 1001;
const CREATE_NEW: i32 = 1002;
const OPEN_SETTINGS: i32 = 1003;
const NOT_NOW: i32 = 1004;

// The file dialogs remember places under these IDs, not under the app's name, and the app
// clears them after each use.
const CHOOSE_DIALOG: GUID = GUID::from_u128(0x6f1c2a3e_5b7d_4e19_9a40_2c8d71f3b5a2);
const CREATE_DIALOG: GUID = GUID::from_u128(0x0b9e4d27_c3a1_4f68_8e52_95d6a7c4e1f3);

pub struct WindowsScreen {
    owner: HWND,
}

impl WindowsScreen {
    pub fn new() -> Self {
        let owner = unsafe {
            CreateWindowExW(WS_EX_TOOLWINDOW, w!("STATIC"), w!(""), WS_POPUP, 0, 0, 0, 0, None, None, None, None)
        };
        WindowsScreen { owner: owner.unwrap_or_default() }
    }

    pub fn owner(&self) -> HWND {
        self.owner
    }

    pub fn show(&self, message: &Message) {
        task_dialog(
            self.owner,
            &Dialog {
                main: message.title,
                content: message.details,
                buttons: &[],
                common: TDCBF_OK_BUTTON,
                verification: None,
                warning: true,
            },
        );
    }
}

impl Default for WindowsScreen {
    fn default() -> Self {
        Self::new()
    }
}

impl Screen for WindowsScreen {
    fn welcome(&self) -> Welcome {
        let (pressed, turn_off_recent_items) = task_dialog(
            self.owner,
            &Dialog {
                main: setup::WELCOME_TITLE,
                content: setup::WELCOME_TEXT,
                buttons: &[(CHOOSE_EXISTING, setup::CHOOSE_EXISTING), (CREATE_NEW, setup::CREATE_NEW)],
                common: TDCBF_CANCEL_BUTTON,
                verification: Some(setup::TURN_OFF_RECENT_ITEMS),
                warning: false,
            },
        );
        match pressed {
            CHOOSE_EXISTING => Welcome::ChooseExisting { turn_off_recent_items },
            CREATE_NEW => Welcome::CreateNew { turn_off_recent_items },
            _ => Welcome::Cancel,
        }
    }

    fn choose_existing_folder(&self) -> Option<String> {
        unsafe {
            let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let options = FOS_PICKFOLDERS
                | FOS_FORCEFILESYSTEM
                | FOS_FORCESHOWHIDDEN
                | FOS_DONTADDTORECENT
                | FOS_PATHMUSTEXIST
                | FOS_NOCHANGEDIR;
            prepare(&dialog, CHOOSE_DIALOG, options, setup::CHOOSE_TITLE, setup::CHOOSE_BUTTON).ok()?;
            show_file_dialog(&dialog, self.owner)
        }
    }

    fn choose_new_folder(&self, suggested_name: &str) -> Option<String> {
        unsafe {
            let dialog: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let options = FOS_FORCEFILESYSTEM
                | FOS_FORCESHOWHIDDEN
                | FOS_DONTADDTORECENT
                | FOS_PATHMUSTEXIST
                | FOS_NOREADONLYRETURN
                | FOS_NOCHANGEDIR;
            prepare(&dialog, CREATE_DIALOG, options, setup::CREATE_TITLE, setup::CREATE_BUTTON).ok()?;
            dialog.SetFileNameLabel(&HSTRING::from(setup::CREATE_NAME_LABEL)).ok()?;
            dialog.SetFileName(&HSTRING::from(suggested_name)).ok()?;
            if let Ok(customize) = dialog.cast::<IFileDialogCustomize>() {
                let _ = customize.AddText(1, &HSTRING::from(setup::CREATE_HINT));
            }
            show_file_dialog(&dialog, self.owner)
        }
    }
}

/// Offers to open Settings when the app can't change a setting itself.
pub fn offer_settings(owner: HWND, title: &str, text: &str) {
    let (pressed, _) = task_dialog(
        owner,
        &Dialog {
            main: title,
            content: text,
            buttons: &[(OPEN_SETTINGS, setup::OPEN_SETTINGS), (NOT_NOW, setup::NOT_NOW)],
            common: TASKDIALOG_COMMON_BUTTON_FLAGS(0),
            verification: None,
            warning: false,
        },
    );
    if pressed == OPEN_SETTINGS {
        let _ = shell_open("ms-settings:personalization-start");
    }
}

struct Dialog<'a> {
    main: &'a str,
    content: &'a str,
    buttons: &'a [(i32, &'a str)],
    common: TASKDIALOG_COMMON_BUTTON_FLAGS,
    verification: Option<&'a str>,
    warning: bool,
}

/// Shows a task dialog and returns the pressed button and the checkbox state.
fn task_dialog(owner: HWND, dialog: &Dialog) -> (i32, bool) {
    let main = wide(dialog.main);
    let content = wide(dialog.content);
    let labels: Vec<Vec<u16>> = dialog.buttons.iter().map(|&(_, label)| wide(label)).collect();
    let buttons: Vec<TASKDIALOG_BUTTON> = dialog
        .buttons
        .iter()
        .zip(&labels)
        .map(|(&(id, _), label)| TASKDIALOG_BUTTON { nButtonID: id, pszButtonText: PCWSTR(label.as_ptr()) })
        .collect();
    let verification = dialog.verification.map(wide);
    let mut flags = TDF_ALLOW_DIALOG_CANCELLATION;
    if verification.is_some() {
        flags = flags | TDF_VERIFICATION_FLAG_CHECKED;
    }
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: owner,
        dwFlags: flags,
        dwCommonButtons: dialog.common,
        // Empty rather than missing: Windows would otherwise show the .exe's name.
        pszWindowTitle: w!(""),
        Anonymous1: TASKDIALOGCONFIG_0 { pszMainIcon: if dialog.warning { TD_WARNING_ICON } else { PCWSTR::null() } },
        pszMainInstruction: PCWSTR(main.as_ptr()),
        pszContent: if dialog.content.is_empty() { PCWSTR::null() } else { PCWSTR(content.as_ptr()) },
        cButtons: buttons.len() as u32,
        pButtons: if buttons.is_empty() { std::ptr::null() } else { buttons.as_ptr() },
        pszVerificationText: verification.as_ref().map_or(PCWSTR::null(), |text| PCWSTR(text.as_ptr())),
        ..Default::default()
    };
    let mut pressed = 0i32;
    let mut checked = BOOL::default();
    let shown = unsafe { TaskDialogIndirect(&config, Some(&raw mut pressed), None, Some(&raw mut checked)) };
    match shown {
        Ok(()) => (pressed, checked.as_bool()),
        Err(_) => (IDCANCEL.0, false),
    }
}

unsafe fn prepare(
    dialog: &IFileDialog,
    client: GUID,
    options: FILEOPENDIALOGOPTIONS,
    title: &str,
    button: &str,
) -> windows::core::Result<()> {
    unsafe {
        dialog.SetClientGuid(&client)?;
        dialog.SetOptions(options)?;
        dialog.SetTitle(&HSTRING::from(title))?;
        dialog.SetOkButtonLabel(&HSTRING::from(button))?;
        if let Some(home) = home_folder() {
            dialog.SetFolder(&home)?;
        }
    }
    Ok(())
}

unsafe fn show_file_dialog(dialog: &IFileDialog, owner: HWND) -> Option<String> {
    unsafe {
        let chosen = dialog.Show(Some(owner)).and_then(|()| dialog.GetResult()).and_then(|item| path_of(&item));
        let _ = dialog.ClearClientData();
        chosen.ok()
    }
}

unsafe fn home_folder() -> Option<IShellItem> {
    unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_Profile, KF_FLAG_DEFAULT, None).ok()?;
        let text = path.to_string().ok();
        CoTaskMemFree(Some(path.0 as *const c_void));
        SHCreateItemFromParsingName::<_, _, IShellItem>(&HSTRING::from(text?), None::<&IBindCtx>).ok()
    }
}

unsafe fn path_of(item: &IShellItem) -> windows::core::Result<String> {
    unsafe {
        let name = item.GetDisplayName(SIGDN_FILESYSPATH)?;
        let text = name.to_string();
        CoTaskMemFree(Some(name.0 as *const c_void));
        text.map_err(|_| windows::core::Error::from_hresult(E_FAIL))
    }
}
