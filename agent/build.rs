fn main() {
    #[cfg(target_os = "windows")]
    {
        println!("cargo:rustc-link-lib=fwpuclnt");
        println!("cargo:rustc-link-lib=rpcrt4");
    }
}
