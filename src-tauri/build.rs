fn main() {
    #[cfg(feature = "desktop")]
    {
        let manifest = include_str!("windows-app-manifest.xml");
        let manifest = if cfg!(feature = "service-client") {
            manifest.replace("requireAdministrator", "asInvoker")
        } else {
            manifest.to_owned()
        };
        let windows = tauri_build::WindowsAttributes::new().app_manifest(manifest);
        let attributes = tauri_build::Attributes::new().windows_attributes(windows);
        tauri_build::try_build(attributes).expect("failed to run Tauri build script");
    }
}
