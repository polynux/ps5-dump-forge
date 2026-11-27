//! Concurrent reads, block-level access, verified-block memory, and corrupt-block handling on
//! [`SharedFpkg`].

mod common;

use std::sync::Arc;

use common::{BIG, build, imagedigs_at};
use ps5_dump_forge_fpkg::{CORRUPT, FpkgSource, SharedFpkg, WRONG_PASSCODE};
use ps5upload_fpkg::ImageMode;
use ps5upload_fpkg::source::SourceTree;

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn shared_fpkg_is_send_and_sync() {
    assert_send_sync::<SharedFpkg>();
}

fn check_concurrent_matches(pkg_path: &std::path::Path, passcode: Option<&str>) {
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
            let chunk_size = 100_003 + t * 13_331;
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
    check_concurrent_matches(&built.path, None);
}

#[test]
fn concurrent_reads_match_fpkg_source_native() {
    let built = build("shared-native", |r| {
        r.image_mode = ImageMode::Native;
        r.seed = Some([0x5A; 16]);
    });
    check_concurrent_matches(&built.path, None);
    let err = SharedFpkg::open(&built.path, Some("11111111111111111111111111111111"))
        .err()
        .expect("wrong passcode must fail")
        .to_string();
    assert!(err.starts_with(WRONG_PASSCODE), "{err}");
}

#[test]
fn verified_outer_blocks_are_not_rehashed() {
    use std::io::{Seek, SeekFrom, Write};

    let built = build("shared-verified", |_| {});
    let digs = imagedigs_at(&built.package());
    let shared = SharedFpkg::open(&built.path, None).unwrap();

    // First read verifies every outer block behind BIG.
    let want = built.bytes(BIG);
    let mut got = vec![0u8; want.len()];
    assert_eq!(shared.read_at(BIG, 0, &mut got).unwrap(), want.len());
    assert_eq!(got, want);

    // Corrupt all of imagedigs on disk; already-verified blocks must still read without rehashing.
    {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&built.path)
            .unwrap();
        let pkg_len = f.metadata().unwrap().len();
        let corrupt_len = (pkg_len as usize - digs).min(4096);
        f.seek(SeekFrom::Start(digs as u64)).unwrap();
        f.write_all(&vec![0xFFu8; corrupt_len]).unwrap();
        f.flush().unwrap();
    }

    let mut again = vec![0u8; want.len()];
    assert_eq!(shared.read_at(BIG, 0, &mut again).unwrap(), want.len());
    assert_eq!(again, want);

    // A fresh open sees the corrupt imagedigs and fails.
    let fresh = SharedFpkg::open(&built.path, None);
    let failed = match fresh {
        Err(_) => true,
        Ok(s) => s.read_at(BIG, 0, &mut again).is_err(),
    };
    assert!(failed, "fresh open must reject corrupt imagedigs");
}

#[test]
fn corrupt_outer_block_fails_every_time() {
    let built = build("shared-corrupt", |_| {});
    let mut pkg = built.package();
    let needle = &built.bytes(BIG)[70_000 + 1000..70_000 + 1064];
    let at = pkg
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("a raw stretch of BIG in the package");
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
