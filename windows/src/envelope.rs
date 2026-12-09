//! The folder's location, encrypted. A random data key encrypts the location with
//! AES-256-GCM, and a key held in the PC's security chip wraps the data key.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};

/// Bound into every envelope, as in the Mac app.
const KEY_INFO: &[u8] = b"PrivateFolder.folder-location.v1";
const VERSION: u32 = 1;
const KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub version: u32,
    pub wrapped_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The PC has no security chip that can hold the key.
    NoHardware,
    /// The key is missing or the chip refused to use it.
    Failed,
}

/// Wraps and unwraps data keys with a key that never leaves the security hardware.
pub trait KeyWrapping {
    fn wrap(&self, data_key: &[u8]) -> Result<Vec<u8>, KeyError>;
    fn unwrap(&self, wrapped_key: &[u8]) -> Result<Vec<u8>, KeyError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    Key(KeyError),
    Random,
    BadEnvelope,
    BadPath,
}

impl From<KeyError> for EnvelopeError {
    fn from(error: KeyError) -> Self {
        EnvelopeError::Key(error)
    }
}

pub fn seal(path: &str, keys: &dyn KeyWrapping) -> Result<Envelope, EnvelopeError> {
    if !is_absolute_path(path) {
        return Err(EnvelopeError::BadPath);
    }
    let mut data_key = [0u8; KEY_SIZE];
    let mut nonce = [0u8; NONCE_SIZE];
    getrandom::fill(&mut data_key).map_err(|_| EnvelopeError::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| EnvelopeError::Random)?;
    let ciphertext = cipher(&data_key)?
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: path.as_bytes(), aad: KEY_INFO })
        .map_err(|_| EnvelopeError::BadEnvelope)?;
    let wrapped_key = keys.wrap(&data_key)?;
    Ok(Envelope { version: VERSION, wrapped_key, nonce: nonce.to_vec(), ciphertext })
}

pub fn open(envelope: &Envelope, keys: &dyn KeyWrapping) -> Result<String, EnvelopeError> {
    if envelope.version != VERSION || envelope.nonce.len() != NONCE_SIZE {
        return Err(EnvelopeError::BadEnvelope);
    }
    let data_key = keys.unwrap(&envelope.wrapped_key)?;
    let plaintext = cipher(&data_key)?
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload { msg: &envelope.ciphertext, aad: KEY_INFO },
        )
        .map_err(|_| EnvelopeError::BadEnvelope)?;
    let path = String::from_utf8(plaintext).map_err(|_| EnvelopeError::BadPath)?;
    if !is_absolute_path(&path) {
        return Err(EnvelopeError::BadPath);
    }
    Ok(path)
}

fn cipher(data_key: &[u8]) -> Result<Aes256Gcm, EnvelopeError> {
    if data_key.len() != KEY_SIZE {
        return Err(EnvelopeError::BadEnvelope);
    }
    Aes256Gcm::new_from_slice(data_key).map_err(|_| EnvelopeError::BadEnvelope)
}

/// A drive path such as `C:\Users\me\.Work`, or a network path such as `\\server\share\.Work`.
fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\";
    let network = path.starts_with("\\\\") && path.len() > 2;
    (drive || network) && !path.contains('\0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Stands in for the security chip: XORs with a fixed pad and records what it saw.
    struct FakeChip {
        pad: u8,
        wrapped: RefCell<Vec<Vec<u8>>>,
    }

    impl FakeChip {
        fn new() -> Self {
            FakeChip { pad: 0x5a, wrapped: RefCell::new(Vec::new()) }
        }
    }

    impl KeyWrapping for FakeChip {
        fn wrap(&self, data_key: &[u8]) -> Result<Vec<u8>, KeyError> {
            let wrapped: Vec<u8> = data_key.iter().map(|b| b ^ self.pad).collect();
            self.wrapped.borrow_mut().push(wrapped.clone());
            Ok(wrapped)
        }
        fn unwrap(&self, wrapped_key: &[u8]) -> Result<Vec<u8>, KeyError> {
            Ok(wrapped_key.iter().map(|b| b ^ self.pad).collect())
        }
    }

    struct MissingKey;

    impl KeyWrapping for MissingKey {
        fn wrap(&self, _: &[u8]) -> Result<Vec<u8>, KeyError> {
            Err(KeyError::Failed)
        }
        fn unwrap(&self, _: &[u8]) -> Result<Vec<u8>, KeyError> {
            Err(KeyError::Failed)
        }
    }

    const PATH: &str = r"C:\Users\me\.Work";

    #[test]
    fn opens_what_it_sealed() {
        let chip = FakeChip::new();
        let envelope = seal(PATH, &chip).unwrap();
        assert_eq!(open(&envelope, &chip).unwrap(), PATH);
    }

    #[test]
    fn keeps_the_location_out_of_the_envelope() {
        let envelope = seal(PATH, &FakeChip::new()).unwrap();
        let stored = serde_json::to_string(&envelope).unwrap();
        assert!(!stored.contains("Work"));
        assert_ne!(envelope.ciphertext, PATH.as_bytes());
    }

    #[test]
    fn uses_a_new_data_key_and_nonce_each_time() {
        let chip = FakeChip::new();
        let first = seal(PATH, &chip).unwrap();
        let second = seal(PATH, &chip).unwrap();
        assert_ne!(first.wrapped_key, second.wrapped_key);
        assert_ne!(first.nonce, second.nonce);
    }

    #[test]
    fn rejects_a_changed_envelope() {
        let chip = FakeChip::new();
        let mut envelope = seal(PATH, &chip).unwrap();
        envelope.ciphertext[0] ^= 1;
        assert_eq!(open(&envelope, &chip), Err(EnvelopeError::BadEnvelope));
    }

    #[test]
    fn rejects_an_unknown_version() {
        let chip = FakeChip::new();
        let mut envelope = seal(PATH, &chip).unwrap();
        envelope.version = 2;
        assert_eq!(open(&envelope, &chip), Err(EnvelopeError::BadEnvelope));
    }

    #[test]
    fn reports_a_key_the_chip_cannot_use() {
        let envelope = seal(PATH, &FakeChip::new()).unwrap();
        assert_eq!(open(&envelope, &MissingKey), Err(EnvelopeError::Key(KeyError::Failed)));
    }

    #[test]
    fn seals_only_full_paths() {
        assert_eq!(seal(r"Users\me", &FakeChip::new()), Err(EnvelopeError::BadPath));
        assert!(seal(r"\\server\share\.Work", &FakeChip::new()).is_ok());
    }
}
