//! Patch packages (`\x7FLIH`): a built package re-wrapped as a patch that carries some of its
//! outer blocks reads back as the files those blocks hold whole.

mod common;

use common::{BIG, build, patch_of};
use ps5_dump_forge_fpkg::FpkgSource;
use ps5upload_fpkg::BLOCK;
use ps5upload_fpkg::source::SourceTree;

const B: usize = BLOCK as usize;

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

#[test]
fn a_patch_lists_only_the_files_it_carries_whole() {
    // A random stretch of the big file is stored raw, so its bytes are found in the package.
    let built = build("patch-some", |_| {});
    let pkg = built.package();
    let pfs_offset = le64(&pkg, 0x10) as usize;
    let needle = &built.bytes(BIG)[70_000 + 1000..70_000 + 1064];
    let at = pkg
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("a raw stretch of the big file");
    let omit = (at - pfs_offset) / B;
    let path = built.path.with_extension("patch.pkg");
    std::fs::write(&path, patch_of(&pkg, &[omit])).unwrap();

    let mut source = FpkgSource::open(&path, None).unwrap();
    let listed: Vec<String> = source.files().iter().map(|f| f.path.clone()).collect();
    assert!(!listed.iter().any(|p| p == BIG), "{listed:?}");
    assert!(
        listed.iter().any(|p| p == "sce_sys/icon0.png"),
        "the container's: {listed:?}"
    );
    for p in &listed {
        assert!(source.read(p).unwrap() == built.bytes(p), "{p}");
    }
    let details = source.details().join("\n");
    let left_out = built.expected.len() - listed.len();
    assert!(
        details.contains(&format!(
            "left out: {left_out} files partly the base game's"
        )),
        "{details}"
    );
}
