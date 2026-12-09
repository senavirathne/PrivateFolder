//! Names for a new folder. On Windows the Hidden attribute hides a folder, so unlike the
//! Mac app the name doesn't need to start with a dot; the suggested name keeps one anyway.

/// A random name in the same form as the Mac app's: a dot followed by a lowercase UUID.
pub fn suggested_name(random: [u8; 16]) -> String {
    let mut bytes = random;
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        ".{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Whether Windows accepts `name` as a single folder name.
pub fn valid_folder_name(name: &str) -> bool {
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let reserved_device = RESERVED.contains(&stem.as_str())
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.chars().count() <= 255
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
        && !reserved_device
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_name_is_a_dot_and_a_uuid() {
        let name = suggested_name([0xab; 16]);
        assert_eq!(name, ".abababab-abab-4bab-abab-abababababab");
        assert!(valid_folder_name(&name));
    }

    #[test]
    fn accepts_ordinary_names() {
        for name in [".Work", "Work", "Client files", "a.b", ".e3b0c442-98fc-1c14"] {
            assert!(valid_folder_name(name), "{name:?}");
        }
    }

    #[test]
    fn rejects_names_windows_does_not_allow() {
        let too_long = "a".repeat(256);
        for name in [
            "", ".", "..", "a/b", "a\\b", "a:b", "a*b", "a?b", "a\"b", "a<b", "a>b", "a|b",
            "name ", "name.", "CON", "con", "NUL.txt", "COM1", "lpt9", "tab\there", &too_long,
        ] {
            assert!(!valid_folder_name(name), "{name:?}");
        }
    }

    #[test]
    fn device_like_names_that_are_not_devices_are_fine() {
        for name in ["CONSOLE", "COM", "COM10", "LPTX", "auxiliary"] {
            assert!(valid_folder_name(name), "{name:?}");
        }
    }
}
