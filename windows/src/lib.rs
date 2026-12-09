//! Private Folder for Windows: opens a hidden folder after a fingerprint, following the
//! rules of the Mac app wherever Windows allows it.

pub mod configuration;
pub mod envelope;
pub mod fingerprints;
pub mod flow;
pub mod folder_name;
pub mod messages;

#[cfg(windows)]
pub mod platform;
