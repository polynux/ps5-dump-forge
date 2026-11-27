//! Concurrent reads, block-level access, verified-block memory, and corrupt-block handling on
//! [`SharedFpkg`].

mod common;

use std::sync::Arc;

use common::{BIG, build, imagedigs_at, patch_of};
use ps5_dump_forge_fpkg::{CORRUPT, FpkgSource, SharedFpkg, WRONG_PASSCODE};
use ps5upload_fpkg::source::SourceTree;
use ps5upload_fpkg::{BLOCK, ImageMode};

fn assert_send_sync<T: Send + Sync>() {}

/// Locate the package offset and outer-block index of a raw stretch of `BIG`.
fn big_raw_location(pkg: &[u8], big: &[u8]) -> (usize, usize) {
    let pfs_offset = u64::from_le_bytes(pkg[0x10..0x18].try_into().unwrap()) as usize;
    let needle = &big[70_000 + 1000..70_000 + 1064];
    let at = pkg
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("a raw stretch of BIG in the package");
    (at, (at - pfs_offset) / BLOCK as usize)
}

#[test]
fn shared_fpkg_is_send_and_sync() {
    assert_send_sync::<SharedFpkg>();
}

fn check_concurrent_matches(
    pkg_path: &std::path::Path,
    passcode: Option<&str>,
    expect_kraken_big: bool,
) {
    let mut seq = FpkgSource::open(pkg_path, passcode).unwrap();
    let shared = Arc::new(SharedFpkg::open(pkg_path, passcode).unwrap());

    assert_eq!(shared.files(), seq.files());
    assert_eq!(shared.empty_dirs(), seq.empty_dirs());
    assert_eq!(shared.is_patch(), seq.is_patch());
    assert_eq!(shared.conflicts(), seq.conflicts());

    let paths: Vec<String> = seq.files().iter().map(|f| f.path.clone()).collect();
    let expected: Arc<Vec<(String, Vec<u8>)>> = Arc::new(
        paths
            .into_iter()
            .map(|p| {
                let data = seq.read(&p).unwrap();
                (p, data)
            })
            .collect(),
    );

    let threads = 8usize;
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let shared = Arc::clone(&shared);
        let expected = Arc::clone(&expected);
        handles.push(std::thread::spawn(move || {
            let chunk_size = 65_537 + t * 13_331;
            let mut scratch = vec![0u8; chunk_size];
            for (path, want) in expected.iter() {
                let mut got = Vec::with_capacity(want.len());
                let mut off = 0u64;
                loop {
                    let n = shared.read_at(path, off, &mut scratch).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&scratch[..n]);
                    off += n as u64;
                }
                assert_eq!(got, *want, "thread {t} read_at mismatch on {path}");
                // EOF returns 0.
                assert_eq!(
                    shared
                        .read_at(path, want.len() as u64, &mut scratch)
                        .unwrap(),
                    0
                );
            }
            if expect_kraken_big {
                // Exercise block_at + decode_block concurrently on BIG.
                let (_, big_want) = expected.iter().find(|(p, _)| p == BIG).unwrap();
                let mut got = Vec::with_capacity(big_want.len());
                let mut off = 0u64;
                while (off as usize) < big_want.len() {
                    let b = shared.block_at(BIG, off).unwrap().expect("Kraken block");
                    assert!(b.index < shared.block_count());
                    let decoded = shared.decode_block(b.index).unwrap();
                    assert_eq!(decoded.len() as u64, b.logical.end - b.logical.start);
                    let avail = (decoded.len() - b.within).min(big_want.len() - off as usize);
                    got.extend_from_slice(&decoded[b.within..b.within + avail]);
                    off += avail as u64;
                }
                assert_eq!(got, *big_want, "thread {t} block_at/decode_block mismatch");
                assert_eq!(shared.block_at(BIG, big_want.len() as u64).unwrap(), None);
            }
            // Container-only entry returns None from block_at.
            assert_eq!(shared.block_at("sce_sys/icon0.png", 0).unwrap(), None);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn concurrent_reads_match_fpkg_source_plaintext() {
    let built = build("shared-plain", |_| {});
    check_concurrent_matches(&built.path, None, true);
}

#[test]
fn concurrent_reads_match_fpkg_source_native() {
    let built = build("shared-native", |r| {
        r.image_mode = ImageMode::Native;
        r.seed = Some([0x5A; 16]);
    });
    check_concurrent_matches(&built.path, None, true);
    let err = SharedFpkg::open(&built.path, Some("11111111111111111111111111111111"))
        .err()
        .expect("wrong passcode must fail")
        .to_string();
    assert!(err.starts_with(WRONG_PASSCODE), "{err}");
}

#[test]
fn concurrent_reads_match_fpkg_source_patch() {
    let built = build("shared-patch", |_| {});
    let pkg = built.package();
    let (_, omit) = big_raw_location(&pkg, built.bytes(BIG));

    // Partial patch omitting the outer block that holds the start of BIG: every file with bytes
    // in that block is left out, the small image files after it and the container entries
    // (sce_sys/*) are still carried and read through ViewAt.
    let partial_path = built.path.with_extension("partial.patch.pkg");
    std::fs::write(&partial_path, patch_of(&pkg, &[omit])).unwrap();
    let partial = SharedFpkg::open(&partial_path, None).unwrap();
    assert!(partial.is_patch());
    assert!(!partial.files().iter().any(|f| f.path == BIG));
    assert!(
        partial
            .files()
            .iter()
            .any(|f| f.path == "sce_sys/icon0.png")
    );
    assert!(
        partial
            .files()
            .iter()
            .any(|f| f.path == "data/nested/deep/leaf.txt")
    );
    drop(partial);
    check_concurrent_matches(&partial_path, None, false);

    // Full patch (all outer blocks carried): exercises ViewAt across multi-64 KiB outer runs
    // (BIG) and the outer-to-container boundary concurrently.
    let full_path = built.path.with_extension("full.patch.pkg");
    std::fs::write(&full_path, patch_of(&pkg, &[])).unwrap();
    check_concurrent_matches(&full_path, None, true);
}

#[test]
fn concurrent_reads_match_fpkg_source_flat() {
    let built = build("shared-flat", |r| {
        r.kraken = false;
    });
    check_concurrent_matches(&built.path, None, false);

    let shared = SharedFpkg::open(&built.path, None).unwrap();
    let want = built.bytes(BIG);
    let mut whole = vec![0u8; want.len()];
    assert_eq!(shared.read_at(BIG, 0, &mut whole).unwrap(), want.len());
    assert_eq!(
        whole, want,
        "one read of every unchecked block of BIG, longer than a run"
    );
    assert_eq!(shared.block_count(), 0);
    assert_eq!(shared.block_at(BIG, 0).unwrap(), None);
    let err = shared
        .decode_block(0)
        .expect_err("flat image has no Kraken blocks")
        .to_string();
    assert!(err.starts_with(CORRUPT), "{err}");
}

#[test]
fn shared_fpkg_edge_cases() {
    let built = build("shared-edges", |_| {});
    let shared = SharedFpkg::open(&built.path, None).unwrap();

    // decode_block(block_count()) errors.
    let err = shared
        .decode_block(shared.block_count())
        .expect_err("out-of-range block index must fail")
        .to_string();
    assert!(err.starts_with(CORRUPT), "{err}");

    // Empty buffer and u64::MAX offset return 0.
    assert_eq!(shared.read_at(BIG, 0, &mut []).unwrap(), 0);
    let mut buf = [0u8; 64];
    assert_eq!(shared.read_at(BIG, u64::MAX, &mut buf).unwrap(), 0);

    // Unknown path errors on both read_at and block_at.
    assert!(shared.read_at("no/such/file.bin", 0, &mut buf).is_err());
    assert!(shared.block_at("no/such/file.bin", 0).is_err());
}

#[test]
fn verified_outer_blocks_are_not_rehashed() {
    use std::io::{Read, Seek, SeekFrom, Write};

    let built = build("shared-verified", |_| {});
    let pkg = built.package();
    let digs = imagedigs_at(&pkg);
    let (_, big_block) = big_raw_location(&pkg, built.bytes(BIG));
    let shared = SharedFpkg::open(&built.path, None).unwrap();

    // First read verifies every outer block behind BIG.
    let want = built.bytes(BIG);
    let mut got = vec![0u8; want.len()];
    assert_eq!(shared.read_at(BIG, 0, &mut got).unwrap(), want.len());
    assert_eq!(got, want);

    // Corrupt BIG's specific imagedigs entry on disk; already-verified blocks must still read
    // without rehashing.
    {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&built.path)
            .unwrap();
        let entry_at = (digs + big_block * 32) as u64;
        let mut entry = [0u8; 32];
        f.seek(SeekFrom::Start(entry_at)).unwrap();
        f.read_exact(&mut entry).unwrap();
        for b in &mut entry {
            *b ^= 0xFF;
        }
        f.seek(SeekFrom::Start(entry_at)).unwrap();
        f.write_all(&entry).unwrap();
        f.flush().unwrap();
    }

    // On another thread: its digest window is empty, so only the verified bitmap can skip the
    // now-corrupt digest.
    let again = std::thread::scope(|s| {
        s.spawn(|| {
            let mut again = vec![0u8; want.len()];
            assert_eq!(shared.read_at(BIG, 0, &mut again).unwrap(), want.len());
            again
        })
        .join()
        .unwrap()
    });
    assert_eq!(again, want);
    let mut again = vec![0u8; want.len()];

    // A fresh open reads BIG's corrupt imagedigs entry and fails.
    let fresh = SharedFpkg::open(&built.path, None).unwrap();
    let err = fresh
        .read_at(BIG, 0, &mut again)
        .expect_err("fresh open must reject corrupt imagedigs")
        .to_string();
    assert!(err.starts_with(CORRUPT), "{err}");
}

#[test]
fn corrupt_outer_block_fails_every_time() {
    let built = build("shared-corrupt", |_| {});
    let mut pkg = built.package();
    let (at, _) = big_raw_location(&pkg, built.bytes(BIG));
    // Flip one bit in the outer block without updating imagedigs.
    pkg[at] ^= 0x01;

    let shared = Arc::new(SharedFpkg::from_bytes(pkg, "corrupt-mem", None).unwrap());
    let mut buf = vec![0u8; built.bytes(BIG).len()];
    for attempt in 0..3 {
        let err = shared
            .read_at(BIG, 0, &mut buf)
            .expect_err("corrupt block must fail every time")
            .to_string();
        assert!(err.starts_with(CORRUPT), "attempt {attempt}: {err}");
    }

    // Also fails every time under concurrent reads.
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let len = built.bytes(BIG).len();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; len];
                let err = shared.read_at(BIG, 0, &mut buf).unwrap_err().to_string();
                assert!(err.starts_with(CORRUPT), "{err}");
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}
