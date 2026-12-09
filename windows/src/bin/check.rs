//! Private Folder device check: reports whether this PC lets an app use the fingerprint
//! reader directly (fingerprint only, no PIN), lists this user's enrolled fingers, tests
//! the TPM key and one touch, and saves the report next to itself. It changes no settings.

#[cfg(not(windows))]
fn main() {
    eprintln!("The device check runs only on Windows.");
    std::process::exit(2);
}

#[cfg(windows)]
struct Report {
    text: String,
    path: Option<std::path::PathBuf>,
}

#[cfg(windows)]
impl Report {
    fn line(&mut self, text: String) {
        println!("{text}");
        self.text.push_str(&text);
        self.text.push('\n');
    }

    fn save(&self) -> bool {
        self.path.as_ref().is_some_and(|path| std::fs::write(path, &self.text).is_ok())
    }
}

#[cfg(windows)]
fn main() {
    use private_folder::envelope::KeyWrapping;
    use private_folder::flow::{HardwareKeys, Verification};
    use private_folder::platform::account::{current_user_sid, sid_string};
    use private_folder::platform::folders::{RECENT_ITEMS_SETTINGS, read_setting};
    use private_folder::platform::keys::TpmKeys;
    use private_folder::platform::{reader, verify_window};
    use std::io::{BufRead, Write as _};

    let path = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|folder| folder.join("Private Folder Check report.txt")));
    let mut report = Report { text: String::new(), path };
    let code = |error: &windows::core::Error| format!("0x{:08X} {}", error.code().0 as u32, error.message().trim());

    report.line("Private Folder device check".into());
    report.line(format!("Windows: {}", windows_version()));
    report.line(format!("App architecture: {}", std::env::consts::ARCH));
    report.line(format!(
        "Enhanced Sign-in Security (bioiso.exe running): {}",
        if reader::enhanced_sign_in_security_running() { "yes" } else { "no" }
    ));

    let sid = current_user_sid();
    match &sid {
        Ok(sid) => report.line(format!("User: {}", sid_string(sid).unwrap_or_else(|error| error.to_string()))),
        Err(error) => report.line(format!("User: can't read ({error})")),
    }

    let units = reader::units();
    match &units {
        Ok(units) if units.is_empty() => report.line("Fingerprint readers apps can use: none".into()),
        Ok(units) => {
            report.line(format!("Fingerprint readers apps can use: {}", units.len()));
            for unit in units {
                report.line(format!(
                    "  - {} ({} {}), unit {}, sensor {}",
                    unit.description, unit.manufacturer, unit.model, unit.id, unit.sensor
                ));
            }
        }
        Err(error) => report.line(format!("Fingerprint readers apps can use: error {}", code(error))),
    }

    if let (Ok(sid), Ok(units)) = (&sid, &units) {
        match reader::enrolled(sid, units) {
            Ok(fingers) if fingers.is_empty() => report.line("Your enrolled fingers: none".into()),
            Ok(fingers) => {
                report.line(format!("Your enrolled fingers: {}", fingers.len()));
                for finger in &fingers {
                    report.line(format!("  - slot {} on {}", finger.finger, finger.sensor));
                }
            }
            Err(error) => report.line(format!("Your enrolled fingers: error {}", code(&error))),
        }
    }

    match TpmKeys.create_key() {
        Ok((name, key)) => {
            let data_key = [7u8; 32];
            let outcome = key
                .wrap(&data_key)
                .and_then(|wrapped| key.unwrap(&wrapped))
                .map(|unwrapped| unwrapped == data_key);
            report.line(match outcome {
                Ok(true) => "TPM key: created, wrapped and unwrapped a test key".into(),
                Ok(false) => "TPM key: unwrapped a different key".into(),
                Err(error) => format!("TPM key: created, but wrapping failed ({error:?})"),
            });
            drop(key);
            TpmKeys.delete(&name);
        }
        Err(error) => report.line(format!("TPM key: can't create ({error:?})")),
    }

    for (key, value) in RECENT_ITEMS_SETTINGS {
        let name = unsafe { value.to_string() }.unwrap_or_default();
        let current = read_setting(key, value).map_or("not set".into(), |data| data.to_string());
        report.line(format!("Recent Items setting {name}: {current}"));
    }

    // Saved now too, in case the touch test can't finish.
    report.save();
    if let (Ok(sid), Ok(units)) = (&sid, &units) {
        if !units.is_empty() {
            println!();
            println!("Touch test: a \"Verify it's you\" window opens. Touch the fingerprint reader.");
            println!("If nothing happens, click the window first. Cancel skips the test.");
            let (result, failure) = verify_window::verify_reporting(sid, units);
            report.line(match result {
                Verification::Matched(finger) => {
                    format!("Touch test: matched your finger (slot {} on {})", finger.finger, finger.sensor)
                }
                Verification::NotMatched => "Touch test: three touches didn't match your enrolled fingers".into(),
                Verification::Cancelled => "Touch test: cancelled".into(),
                Verification::Failed => match failure {
                    Some(failure) => format!("Touch test: error 0x{:08X} {}", failure.0 as u32, failure.message().trim()),
                    None => "Touch test: failed".into(),
                },
            });
        }
    }

    println!();
    match (report.save(), &report.path) {
        (true, Some(path)) => println!("Saved this report to {}", path.display()),
        _ => println!("Couldn't save the report; copy the text above instead."),
    }
    print!("Press Enter to close.");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().lock().read_line(&mut String::new());
}

#[cfg(windows)]
fn windows_version() -> String {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW};
    use windows::core::{PCWSTR, w};

    const KEY: PCWSTR = w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let text = |value: PCWSTR| {
        let mut buffer = [0u16; 256];
        let mut size = (buffer.len() * 2) as u32;
        let result = unsafe {
            RegGetValueW(HKEY_LOCAL_MACHINE, KEY, value, RRF_RT_REG_SZ, None, Some(buffer.as_mut_ptr().cast()), Some(&raw mut size))
        };
        if result.is_ok() { private_folder::platform::from_wide(&buffer) } else { "?".into() }
    };
    let mut revision = 0u32;
    let mut size = 4u32;
    let _ = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, KEY, w!("UBR"), RRF_RT_REG_DWORD, None, Some((&raw mut revision).cast()), Some(&raw mut size))
    };
    format!("{} {} build {}.{revision}", text(w!("ProductName")), text(w!("DisplayVersion")), text(w!("CurrentBuild")))
}
