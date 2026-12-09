//! Settings stored on the app itself: an NTFS alternate data stream on the .exe, the
//! Windows counterpart of the Mac app's extended attribute on its bundle. The stream doesn't
//! change the program's bytes, and deleting the app deletes it.

use super::account::OwnedHandle;
use crate::configuration::{InstallationIdentity, MAXIMUM_SIZE};
use crate::flow::{Installation, SettingsStore};
use std::io;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, GENERIC_READ, GENERIC_WRITE};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FILE_CREATION_DISPOSITION,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileBasicInfo, FileIdInfo, FlushFileBuffers, GetFileInformationByHandleEx, GetFileSizeEx,
    OPEN_EXISTING, ReadFile, TRUNCATE_EXISTING, WriteFile,
};
use windows::core::HSTRING;

const STREAM_NAME: &str = "local.privatefolder.windows.configuration";

pub struct ExeSettings {
    stream: HSTRING,
}

impl ExeSettings {
    pub fn for_file(exe: &str) -> Self {
        ExeSettings { stream: HSTRING::from(format!("{exe}:{STREAM_NAME}")) }
    }

    fn open(&self, access: u32, disposition: FILE_CREATION_DISPOSITION) -> windows::core::Result<OwnedHandle> {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let attributes = FILE_ATTRIBUTE_NORMAL;
        unsafe { CreateFileW(&self.stream, access, share, None, disposition, attributes, None) }.map(OwnedHandle)
    }
}

impl SettingsStore for ExeSettings {
    // A missing stream alone means first launch. A read or permission failure must not
    // look like a missing configuration.
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        let file = match self.open(GENERIC_READ.0, OPEN_EXISTING) {
            Ok(file) => file,
            Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut size = 0i64;
        unsafe { GetFileSizeEx(file.0, &mut size) }?;
        let size = usize::try_from(size).map_err(io::Error::other)?;
        if size == 0 || size > MAXIMUM_SIZE {
            return Err(io::Error::other("settings have an unexpected size"));
        }
        let mut data = vec![0u8; size];
        let mut read = 0u32;
        unsafe { ReadFile(file.0, Some(&mut data), Some(&raw mut read), None) }?;
        if read as usize != size {
            return Err(io::Error::other("settings changed while reading"));
        }
        Ok(Some(data))
    }

    fn save(&self, data: &[u8], expected: Option<&[u8]>) -> io::Result<()> {
        if data.len() > MAXIMUM_SIZE {
            return Err(io::Error::other("settings are too large"));
        }
        // Reject changes noticed during setup. Create-only also stops two first-time saves
        // from racing; replacing is not a compare-and-swap.
        if self.load()?.as_deref() != expected {
            return Err(io::Error::other("settings changed during setup"));
        }
        let disposition = if expected.is_none() { CREATE_NEW } else { TRUNCATE_EXISTING };
        let file = self.open(GENERIC_WRITE.0, disposition)?;
        let mut written = 0u32;
        unsafe { WriteFile(file.0, Some(data), Some(&raw mut written), None) }?;
        unsafe { FlushFileBuffers(file.0) }?;
        drop(file);
        if written as usize != data.len() || self.load()?.as_deref() != Some(data) {
            return Err(io::Error::other("settings did not save"));
        }
        Ok(())
    }
}

/// Which copy of the app this is, by file ID. A copy gets a new ID; moving or renaming the
/// app on the same drive keeps it.
pub struct ExeInstallation {
    exe: HSTRING,
}

impl ExeInstallation {
    pub fn for_file(exe: &str) -> Self {
        ExeInstallation { exe: HSTRING::from(exe) }
    }
}

impl Installation for ExeInstallation {
    fn identity(&self) -> io::Result<InstallationIdentity> {
        unsafe {
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            let file = CreateFileW(&self.exe, FILE_READ_ATTRIBUTES.0, share, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None)
                .map(OwnedHandle)?;
            let mut id = FILE_ID_INFO::default();
            GetFileInformationByHandleEx(file.0, FileIdInfo, (&mut id as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32)?;
            let mut basic = FILE_BASIC_INFO::default();
            GetFileInformationByHandleEx(file.0, FileBasicInfo, (&mut basic as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32)?;
            Ok(InstallationIdentity {
                volume: id.VolumeSerialNumber,
                file_id: id.FileId.Identifier.to_vec(),
                created: basic.CreationTime as u64,
            })
        }
    }
}
