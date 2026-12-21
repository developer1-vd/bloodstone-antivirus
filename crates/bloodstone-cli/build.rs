//! On Windows, embeds BloodStone's icon and version details in the .exe, so Explorer, the taskbar
//! and "Properties" show them. Other platforms take the icon from the window at run time.
fn main() {
    let icon = "../bloodstone-gui/assets/icon.ico";
    println!("cargo:rerun-if-changed={icon}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon(icon).set("ProductName", "BloodStone").set("FileDescription", "BloodStone antivirus (command line)").set("LegalCopyright", "MIT license");
    // A missing resource compiler shouldn't stop the build; the program just has the default icon.
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed the Windows icon: {e}");
    }
}
