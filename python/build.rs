// PyO3 with `extension-module` defers Python C-API symbols
// (`__Py_NoneStruct`, `Py_True`, …) to runtime — Python resolves them
// when it dlopen's the `.so`. The macOS linker (ld64) is strict about
// undefined symbols at link time, so it errors out unless we tell it
// "these will be provided dynamically." Linux's linker is permissive
// by default and doesn't need this.
//
// Maturin sets these flags automatically; this build.rs makes plain
// `cargo build -p axiom-sdk-python` work too.
fn main() {
    if cfg!(target_os = "macos") {
        println!("cargo:rustc-link-arg=-undefined");
        println!("cargo:rustc-link-arg=dynamic_lookup");
    }
}
