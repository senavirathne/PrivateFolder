//! Embeds the manifest, the license and, when the build made one, the app icon.

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=private-folder.ico");
    println!("cargo:rerun-if-changed=../LICENSE");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let here = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let mut script = format!(
        "1 24 \"{}\"\n1 RCDATA \"{}\"\n",
        quoted(&here.join("app.manifest")),
        quoted(&here.join("../LICENSE"))
    );
    let icon = here.join("private-folder.ico");
    if icon.exists() {
        script.push_str(&format!("1 ICON \"{}\"\n", quoted(&icon)));
    }
    let resources = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("resources.rc");
    std::fs::write(&resources, script).unwrap();
    embed_resource::compile(&resources, embed_resource::NONE).manifest_required().unwrap();
}

/// A path as a resource script string.
fn quoted(path: &Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
}
