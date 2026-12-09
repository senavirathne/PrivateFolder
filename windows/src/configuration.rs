//! What setup saves on the app itself: which copy of the app it belongs to, the name of
//! the key in the security chip, the encrypted location and the fingerprints saved at setup.

use crate::envelope::Envelope;
use crate::fingerprints::Enrollment;
use serde::{Deserialize, Serialize};

pub const MAXIMUM_SIZE: usize = 65536;
const VERSION: u32 = 1;

/// Filesystem identity of the app's .exe, not a personal folder path. A copy of the app
/// has a different file ID even when its name and bytes are identical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationIdentity {
    pub volume: u64,
    pub file_id: Vec<u8>,
    pub created: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedConfiguration {
    pub version: u32,
    pub installation: InstallationIdentity,
    pub key_name: String,
    pub envelope: Envelope,
    pub fingerprints: Vec<Enrollment>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigurationError {
    TooLarge,
    Unreadable,
}

impl SavedConfiguration {
    pub fn new(
        installation: InstallationIdentity,
        key_name: String,
        envelope: Envelope,
        fingerprints: Vec<Enrollment>,
    ) -> Self {
        SavedConfiguration { version: VERSION, installation, key_name, envelope, fingerprints }
    }
}

pub fn encode(configuration: &SavedConfiguration) -> Result<Vec<u8>, ConfigurationError> {
    let data = serde_json::to_vec(configuration).map_err(|_| ConfigurationError::Unreadable)?;
    if data.len() > MAXIMUM_SIZE {
        return Err(ConfigurationError::TooLarge);
    }
    Ok(data)
}

pub fn decode(data: &[u8]) -> Result<SavedConfiguration, ConfigurationError> {
    if data.is_empty() || data.len() > MAXIMUM_SIZE {
        return Err(ConfigurationError::TooLarge);
    }
    let configuration: SavedConfiguration =
        serde_json::from_slice(data).map_err(|_| ConfigurationError::Unreadable)?;
    if configuration.version != VERSION {
        return Err(ConfigurationError::Unreadable);
    }
    Ok(configuration)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample() -> SavedConfiguration {
        SavedConfiguration::new(
            InstallationIdentity { volume: 7, file_id: vec![1; 16], created: 42 },
            "key".into(),
            Envelope { version: 1, wrapped_key: vec![2; 256], nonce: vec![3; 12], ciphertext: vec![4; 40] },
            vec![Enrollment { sensor: "reader".into(), finger: 245 }],
        )
    }

    #[test]
    fn decodes_what_it_encodes() {
        let configuration = sample();
        assert_eq!(decode(&encode(&configuration).unwrap()).unwrap(), configuration);
    }

    #[test]
    fn rejects_unreadable_data() {
        assert_eq!(decode(b"not settings"), Err(ConfigurationError::Unreadable));
        assert_eq!(decode(b""), Err(ConfigurationError::TooLarge));
    }

    #[test]
    fn rejects_an_unknown_version() {
        let mut configuration = sample();
        configuration.version = 2;
        let data = serde_json::to_vec(&configuration).unwrap();
        assert_eq!(decode(&data), Err(ConfigurationError::Unreadable));
    }

    #[test]
    fn rejects_oversized_data() {
        assert_eq!(decode(&vec![b' '; MAXIMUM_SIZE + 1]), Err(ConfigurationError::TooLarge));
        let mut configuration = sample();
        configuration.envelope.ciphertext = vec![0; MAXIMUM_SIZE];
        assert_eq!(encode(&configuration), Err(ConfigurationError::TooLarge));
    }
}
