//! Fingerprint-only checks through the Windows Biometric Framework (WinBio). Windows Hello
//! would also accept a PIN or a face, so the app asks the fingerprint reader directly.
//! Windows doesn't allow this for readers running Enhanced Sign-in Security.

use super::account::{OwnedHandle, current_user_sid};
use super::{from_wide, verify_window};
use crate::fingerprints::Enrollment;
use crate::flow::{FingerprintReader, ReaderProblem, Verification};
use std::ffi::c_void;
use windows::Win32::Devices::BiometricFramework::{
    WINBIO_E_BAD_CAPTURE, WINBIO_E_CANCELED, WINBIO_E_UNKNOWN_ID, WINBIO_IDENTITY, WINBIO_POOL_SYSTEM,
    WINBIO_UNIT_SCHEMA, WinBioCloseSession, WinBioEnumBiometricUnits, WinBioEnumEnrollments, WinBioFree,
    WinBioIdentify, WinBioOpenSession,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

// From winbio_types.h; the windows crate doesn't carry these macros.
pub const WINBIO_TYPE_FINGERPRINT: u32 = 0x0000_0008;
const WINBIO_FLAG_DEFAULT: u32 = 0;
const WINBIO_ID_TYPE_SID: u32 = 3;

/// A fingerprint reader. `sensor` is its device instance ID, which stays the same across
/// restarts, unlike the unit ID.
#[derive(Clone, Debug)]
pub struct Unit {
    pub id: u32,
    pub sensor: String,
    pub description: String,
    pub manufacturer: String,
    pub model: String,
}

pub fn units() -> windows::core::Result<Vec<Unit>> {
    unsafe {
        let mut array: *mut WINBIO_UNIT_SCHEMA = std::ptr::null_mut();
        let mut count = 0usize;
        WinBioEnumBiometricUnits(WINBIO_TYPE_FINGERPRINT, &mut array, &mut count)?;
        if array.is_null() {
            return Ok(Vec::new());
        }
        let units = std::slice::from_raw_parts(array, count)
            .iter()
            .map(|unit| Unit {
                id: unit.UnitId,
                sensor: from_wide(&unit.DeviceInstanceId),
                description: from_wide(&unit.Description),
                manufacturer: from_wide(&unit.Manufacturer),
                model: from_wide(&unit.Model),
            })
            .collect();
        let _ = WinBioFree(array as *const c_void);
        Ok(units)
    }
}

/// A WinBio session on the system pool, closed when dropped.
pub struct Session(pub u32);

impl Drop for Session {
    fn drop(&mut self) {
        let _ = unsafe { WinBioCloseSession(self.0) };
    }
}

pub fn open_session() -> windows::core::Result<Session> {
    unsafe { WinBioOpenSession(WINBIO_TYPE_FINGERPRINT, WINBIO_POOL_SYSTEM, WINBIO_FLAG_DEFAULT, None, None) }
        .map(Session)
}

pub fn identity_of(sid: &[u8]) -> WINBIO_IDENTITY {
    let mut identity: WINBIO_IDENTITY = unsafe { std::mem::zeroed() };
    identity.Type = WINBIO_ID_TYPE_SID;
    unsafe {
        identity.Value.AccountSid.Size = sid.len() as u32;
        identity.Value.AccountSid.Data[..sid.len()].copy_from_slice(sid);
    }
    identity
}

fn is_user(identity: &WINBIO_IDENTITY, sid: &[u8]) -> bool {
    identity.Type == WINBIO_ID_TYPE_SID
        && unsafe {
            let account = identity.Value.AccountSid;
            account.Size as usize == sid.len() && &account.Data[..sid.len()] == sid
        }
}

/// This user's enrolled fingers on every reader.
pub fn enrolled(sid: &[u8], units: &[Unit]) -> windows::core::Result<Vec<Enrollment>> {
    let session = open_session()?;
    let identity = identity_of(sid);
    let mut list = Vec::new();
    for unit in units {
        unsafe {
            let mut fingers: *mut u8 = std::ptr::null_mut();
            let mut count = 0usize;
            match WinBioEnumEnrollments(session.0, unit.id, &identity, &mut fingers, Some(&raw mut count)) {
                Ok(()) => {
                    if !fingers.is_null() {
                        for &finger in std::slice::from_raw_parts(fingers, count) {
                            list.push(Enrollment { sensor: unit.sensor.clone(), finger });
                        }
                        let _ = WinBioFree(fingers as *const c_void);
                    }
                }
                // No fingers for this user on this reader.
                Err(error) if error.code() == WINBIO_E_UNKNOWN_ID => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(list)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    /// This user's finger matched: the reader's unit ID and the finger's slot.
    Matched { unit: u32, finger: u8 },
    /// Someone else's finger, or a finger that isn't enrolled.
    NotMatched,
    /// The reader couldn't read the finger; touching again may work.
    Unreadable,
    Cancelled,
    Failed(windows::core::HRESULT),
}

/// Waits for one touch on an open session. WinBio only gives a touch to the app whose
/// window has focus.
pub fn identify(session: u32, sid: &[u8]) -> Touch {
    let mut unit = 0u32;
    let mut identity: WINBIO_IDENTITY = unsafe { std::mem::zeroed() };
    let mut finger = 0u8;
    let mut reject = 0u32;
    let result = unsafe {
        WinBioIdentify(session, Some(&raw mut unit), Some(&raw mut identity), Some(&raw mut finger), Some(&raw mut reject))
    };
    match result {
        Ok(()) if is_user(&identity, sid) => Touch::Matched { unit, finger },
        Ok(()) => Touch::NotMatched,
        Err(error) if error.code() == WINBIO_E_UNKNOWN_ID => Touch::NotMatched,
        Err(error) if error.code() == WINBIO_E_BAD_CAPTURE => Touch::Unreadable,
        Err(error) if error.code() == WINBIO_E_CANCELED => Touch::Cancelled,
        Err(error) => Touch::Failed(error.code()),
    }
}

/// Enhanced Sign-in Security keeps fingerprint matching in an isolated process, bioiso.exe.
pub fn enhanced_sign_in_security_running() -> bool {
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return false;
        };
        let snapshot = OwnedHandle(snapshot);
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut found = Process32FirstW(snapshot.0, &mut entry).is_ok();
        while found {
            if from_wide(&entry.szExeFile).eq_ignore_ascii_case("bioiso.exe") {
                return true;
            }
            found = Process32NextW(snapshot.0, &mut entry).is_ok();
        }
        false
    }
}

pub struct WinBioReader;

impl WinBioReader {
    /// What to report when WinBio can't help: Windows keeps the reader for itself under
    /// Enhanced Sign-in Security, or `otherwise`.
    fn problem(otherwise: ReaderProblem) -> ReaderProblem {
        if enhanced_sign_in_security_running() { ReaderProblem::Reserved } else { otherwise }
    }
}

impl FingerprintReader for WinBioReader {
    fn check(&self) -> Result<(), ReaderProblem> {
        let units = units().map_err(|_| Self::problem(ReaderProblem::Failed))?;
        if units.is_empty() {
            return Err(Self::problem(ReaderProblem::NoReader));
        }
        if self.enrolled()?.is_empty() {
            return Err(Self::problem(ReaderProblem::NoFingerprints));
        }
        Ok(())
    }

    fn enrolled(&self) -> Result<Vec<Enrollment>, ReaderProblem> {
        let sid = current_user_sid().map_err(|_| ReaderProblem::Failed)?;
        let units = units().map_err(|_| Self::problem(ReaderProblem::Failed))?;
        enrolled(&sid, &units).map_err(|_| Self::problem(ReaderProblem::Failed))
    }

    fn verify(&self) -> Verification {
        match (current_user_sid(), units()) {
            (Ok(sid), Ok(units)) => verify_window::verify(&sid, &units),
            _ => Verification::Failed,
        }
    }
}
