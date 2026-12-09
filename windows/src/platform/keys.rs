//! A key held in the PC's TPM security chip through the Microsoft Platform Crypto Provider.
//! The key never leaves the chip; it wraps the data key that encrypts the folder's location.
//!
//! Unlike the Mac app's Secure Enclave key, Windows can't require a fingerprint to use it:
//! any program running as this user could ask the chip to unwrap. The app only does so
//! after a saved finger matches.

use crate::envelope::{KeyError, KeyWrapping};
use crate::flow::HardwareKeys;
use std::ffi::c_void;
use windows::Win32::Security::Cryptography::{
    BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_KEY_SPEC,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
    NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject,
    NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
};
use windows::core::HSTRING;

const KEY_BITS: u32 = 2048;

pub struct TpmKeys;

struct Provider(NCRYPT_PROV_HANDLE);

impl Drop for Provider {
    fn drop(&mut self) {
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.0.0)) };
    }
}

pub struct TpmKey {
    key: NCRYPT_KEY_HANDLE,
    _provider: Provider,
}

impl Drop for TpmKey {
    fn drop(&mut self) {
        if !self.key.is_invalid() {
            let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.key.0)) };
        }
    }
}

impl TpmKey {
    /// Removes the key from the chip.
    fn delete(mut self) {
        // NCryptDeleteKey also frees the handle, so Drop must not free it again.
        let _ = unsafe { NCryptDeleteKey(self.key, NCRYPT_SILENT_FLAG.0) };
        self.key = NCRYPT_KEY_HANDLE::default();
    }
}

fn provider() -> Result<Provider, KeyError> {
    let mut handle = NCRYPT_PROV_HANDLE::default();
    unsafe { NCryptOpenStorageProvider(&mut handle, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
        .map_err(|_| KeyError::NoHardware)?;
    Ok(Provider(handle))
}

/// A random name with nothing that identifies the app.
fn new_key_name() -> Result<String, KeyError> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| KeyError::Failed)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

impl TpmKeys {
    fn open_key(&self, name: &str) -> Result<TpmKey, KeyError> {
        let provider = provider()?;
        let mut key = NCRYPT_KEY_HANDLE::default();
        unsafe { NCryptOpenKey(provider.0, &mut key, &HSTRING::from(name), CERT_KEY_SPEC(0), NCRYPT_SILENT_FLAG) }
            .map_err(|_| KeyError::Failed)?;
        Ok(TpmKey { key, _provider: provider })
    }

    pub fn create_key(&self) -> Result<(String, TpmKey), KeyError> {
        let provider = provider()?;
        let name = new_key_name()?;
        let mut handle = NCRYPT_KEY_HANDLE::default();
        unsafe {
            NCryptCreatePersistedKey(provider.0, &mut handle, BCRYPT_RSA_ALGORITHM, &HSTRING::from(name.as_str()), CERT_KEY_SPEC(0), NCRYPT_FLAGS(0))
        }
        .map_err(|_| KeyError::Failed)?;
        let key = TpmKey { key: handle, _provider: provider };
        let object = NCRYPT_HANDLE(key.key.0);
        let finished = unsafe {
            NCryptSetProperty(object, NCRYPT_LENGTH_PROPERTY, &KEY_BITS.to_le_bytes(), NCRYPT_FLAGS(0))
                .and_then(|()| NCryptSetProperty(object, NCRYPT_KEY_USAGE_PROPERTY, &NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes(), NCRYPT_FLAGS(0)))
                .and_then(|()| NCryptFinalizeKey(key.key, NCRYPT_SILENT_FLAG))
        };
        match finished {
            Ok(()) => Ok((name, key)),
            Err(_) => {
                key.delete();
                Err(KeyError::Failed)
            }
        }
    }
}

impl HardwareKeys for TpmKeys {
    fn create(&self) -> Result<(String, Box<dyn KeyWrapping>), KeyError> {
        let (name, key) = self.create_key()?;
        Ok((name, Box::new(key)))
    }

    fn open(&self, name: &str) -> Result<Box<dyn KeyWrapping>, KeyError> {
        Ok(Box::new(self.open_key(name)?))
    }

    fn delete(&self, name: &str) {
        if let Ok(key) = self.open_key(name) {
            key.delete();
        }
    }
}

impl TpmKey {
    fn padding() -> BCRYPT_OAEP_PADDING_INFO {
        BCRYPT_OAEP_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, pbLabel: std::ptr::null_mut(), cbLabel: 0 }
    }

    fn run(&self, input: &[u8], encrypt: bool) -> Result<Vec<u8>, KeyError> {
        let padding = Self::padding();
        let padding = Some(&padding as *const BCRYPT_OAEP_PADDING_INFO as *const c_void);
        let flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
        let call = |output: Option<&mut [u8]>, size: &mut u32| unsafe {
            if encrypt {
                NCryptEncrypt(self.key, Some(input), padding, output, size, flags)
            } else {
                NCryptDecrypt(self.key, Some(input), padding, output, size, flags)
            }
        };
        let mut size = 0u32;
        call(None, &mut size).map_err(|_| KeyError::Failed)?;
        let mut output = vec![0u8; size as usize];
        call(Some(&mut output), &mut size).map_err(|_| KeyError::Failed)?;
        output.truncate(size as usize);
        Ok(output)
    }
}

impl KeyWrapping for TpmKey {
    fn wrap(&self, data_key: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.run(data_key, true)
    }

    fn unwrap(&self, wrapped_key: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.run(wrapped_key, false)
    }
}
