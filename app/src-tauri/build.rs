use quote::{quote, ToTokens};
use std::{env, fs, path::Path};

fn main() {
    let attributes = tauri_build::Attributes::new().codegen(tauri_build::CodegenContext::new());
    tauri_build::try_build(attributes).expect("failed to generate Tauri context");

    // include_image! writes the cached RGBA after rustc starts, making the
    // very next build dirty even when the icon hasn't changed.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=icons/tray.png");
        let icon =
            tauri_codegen::image::CachedIcon::new(&quote!(::tauri), Path::new("icons/tray.png"))
                .expect("failed to load tray icon");
        let out = env::var_os("OUT_DIR").unwrap();
        fs::write(
            Path::new(&out).join("tray.rs"),
            icon.into_token_stream().to_string(),
        )
        .expect("failed to generate tray icon");
    }
}
