#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    std::process::exit(private_folder::platform::run());

    #[cfg(not(windows))]
    {
        eprintln!("Private Folder for Windows runs only on Windows.");
        std::process::exit(2);
    }
}
