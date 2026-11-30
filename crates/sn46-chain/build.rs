//! The subxt macro reads `metadata/spec-497.scale` at compile time but does not tell cargo, so a
//! replaced metadata file would leave the old generated code in place (found on 30 Nov: the
//! start-up check refused the node it was generated from). Tell cargo.
#[expect(clippy::disallowed_macros, reason = "cargo reads build script output from stdout")]
fn main() {
    println!("cargo:rerun-if-changed=metadata/spec-497.scale");
}
