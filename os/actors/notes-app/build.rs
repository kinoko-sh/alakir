fn main() {
    println!("cargo:rustc-link-arg=-zstack-size=16384");
}
