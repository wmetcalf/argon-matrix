//! Emits the `no_pcre2` cfg for targets where PCRE2 (C, compiled by the `cc` crate)
//! can't exist: bare wasm (`wasm32-unknown-unknown`) has no C toolchain or libc.
//! WASI (`target_os = "wasi"`) DOES have a C sysroot, so PCRE2 builds there
//! (interpreter-only — wasm forbids the sljit JIT's runtime codegen). Keep this in
//! sync with the `pcre2` target dependency's `cfg(...)` in Cargo.toml.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(no_pcre2)");
    let family = std::env::var("CARGO_CFG_TARGET_FAMILY").unwrap_or_default();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let is_wasm = family.split(',').any(|f| f == "wasm");
    if is_wasm && os != "wasi" {
        println!("cargo::rustc-cfg=no_pcre2");
    }
    #[cfg(feature = "re2")]
    if !is_wasm {
        let re2 = pkg_config::Config::new()
            .cargo_metadata(false)
            .probe("re2")
            .expect("the `re2` feature requires a system RE2 library and pkg-config");
        println!("cargo::rerun-if-changed=src/re2_backend.cc");
        cc::Build::new()
            .cpp(true)
            .std("c++17")
            .includes(re2.include_paths)
            .file("src/re2_backend.cc")
            .compile("argon_matrix_re2");
        pkg_config::probe_library("re2").expect("emit RE2 linker flags");
    }
}
