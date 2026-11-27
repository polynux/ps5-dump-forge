//! Open a PS5 debug `.pkg` with [`SharedFpkg`] and hash or benchmark files in parallel.
//!
//! Usage:
//!   cargo run --release -p ps5-dump-forge-fpkg --example hash_files -- [OPTIONS] <pkg> [file ...]
//!
//! Options:
//!   --threads N   Worker threads (default: 4)
//!   --list        Print the files in the package and exit
//!   --bench FILE  Read FILE whole with --threads workers (no hashing) and report MiB/s

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::Instant;

use ps5_dump_forge_fpkg::SharedFpkg;

const CHUNK: usize = 4 << 20;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut threads = 4usize;
    let mut list = false;
    let mut bench: Option<String> = None;
    let mut pkg_path: Option<PathBuf> = None;
    let mut files = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--threads" => {
                threads = args.next().ok_or("--threads requires a number")?.parse()?;
                if threads == 0 {
                    return Err("--threads must be >= 1".into());
                }
            }
            "--list" => list = true,
            "--bench" => bench = Some(args.next().ok_or("--bench requires a file path")?),
            "-h" | "--help" => {
                println!(
                    "usage: hash_files [--threads N] [--list] [--bench FILE] <pkg> [file ...]"
                );
                return Ok(());
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}").into()),
            _ if pkg_path.is_none() => pkg_path = Some(PathBuf::from(arg)),
            _ => files.push(arg),
        }
    }
    let Some(pkg_path) = pkg_path else {
        eprintln!("usage: hash_files [--threads N] [--list] [--bench FILE] <pkg> [file ...]");
        std::process::exit(2);
    };

    let t0 = Instant::now();
    let pkg = Arc::new(SharedFpkg::open(&pkg_path, None)?);
    let open_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "opened {} ({} files, {} Kraken blocks) in {:.1} ms | {}",
        pkg_path.display(),
        pkg.files().len(),
        pkg.block_count(),
        open_ms,
        rss_summary()
    );

    if list {
        for f in pkg.files() {
            println!("{:>14}  {}", f.size, f.path);
        }
        return Ok(());
    }

    if let Some(path) = bench {
        let size = pkg
            .files()
            .iter()
            .find(|f| f.path == path)
            .ok_or_else(|| format!("{path} not found"))?
            .size;
        let t1 = Instant::now();
        let next_off = Arc::new(AtomicU64::new(0));
        let mut checksum = 0u64;
        std::thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
            let mut handles = Vec::with_capacity(threads);
            for _ in 0..threads {
                let pkg = Arc::clone(&pkg);
                let next_off = Arc::clone(&next_off);
                let path = path.as_str();
                handles.push(s.spawn(move || -> ps5upload_fpkg::Result<u64> {
                    let mut buf = vec![0u8; CHUNK];
                    let mut acc = 0u64;
                    loop {
                        let off = next_off.fetch_add(CHUNK as u64, Ordering::Relaxed);
                        if off >= size {
                            break;
                        }
                        let n = pkg.read_at(path, off, &mut buf)?;
                        if n == 0 {
                            break;
                        }
                        acc = acc.wrapping_add(u64::from(buf[0]) + u64::from(buf[n - 1]));
                    }
                    Ok(acc)
                }));
            }
            for h in handles {
                checksum = checksum.wrapping_add(h.join().unwrap()?);
            }
            Ok(())
        })?;
        let secs = t1.elapsed().as_secs_f64();
        let mib = size as f64 / (1024.0 * 1024.0);
        println!(
            "bench {path}: {size} bytes in {:.3} s ({:.1} MiB/s, {threads} thread(s), tag={checksum:#x}) | {}",
            secs,
            if secs > 0.0 { mib / secs } else { 0.0 },
            rss_summary()
        );
        return Ok(());
    }

    for path in &files {
        let size = pkg
            .files()
            .iter()
            .find(|f| f.path == *path)
            .ok_or_else(|| format!("{path} not found"))?
            .size;
        let t1 = Instant::now();
        let digest = hash_file_parallel(&pkg, path, size, threads)?;
        let secs = t1.elapsed().as_secs_f64();
        let mib = size as f64 / (1024.0 * 1024.0);
        println!(
            "{}  {:>12}  {}  ({:.3} s, {:.1} MiB/s)",
            hex(&digest),
            size,
            path,
            secs,
            if secs > 0.0 { mib / secs } else { 0.0 }
        );
    }
    if !files.is_empty() {
        println!("done | {}", rss_summary());
    }
    Ok(())
}

/// Read `path` in parallel chunks across `threads` workers and feed them in order to SHA-256.
fn hash_file_parallel(
    pkg: &Arc<SharedFpkg>,
    path: &str,
    size: u64,
    threads: usize,
) -> ps5upload_fpkg::Result<[u8; 32]> {
    if threads == 1 || size <= CHUNK as u64 {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; CHUNK.min(size.max(1) as usize)];
        let mut off = 0u64;
        while off < size {
            let n = pkg.read_at(path, off, &mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            off += n as u64;
        }
        return Ok(h.finish());
    }

    let total_chunks = size.div_ceil(CHUNK as u64);
    let next_chunk = Arc::new(AtomicU64::new(0));
    let (tx, rx) = sync_channel::<(u64, ps5upload_fpkg::Result<Vec<u8>>)>(threads * 2);

    std::thread::scope(|s| {
        for _ in 0..threads {
            let pkg = Arc::clone(pkg);
            let next_chunk = Arc::clone(&next_chunk);
            let tx = tx.clone();
            s.spawn(move || {
                loop {
                    let idx = next_chunk.fetch_add(1, Ordering::Relaxed);
                    if idx >= total_chunks {
                        break;
                    }
                    let off = idx * CHUNK as u64;
                    let want = (size - off).min(CHUNK as u64) as usize;
                    let mut buf = vec![0u8; want];
                    let res = pkg.read_at(path, off, &mut buf).map(|n| {
                        buf.truncate(n);
                        buf
                    });
                    if tx.send((idx, res)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);

        let mut h = Sha256::new();
        let mut expected = 0u64;
        let mut pending = std::collections::BTreeMap::<u64, Vec<u8>>::new();
        for (idx, res) in rx {
            let data = res?;
            pending.insert(idx, data);
            while let Some(chunk) = pending.remove(&expected) {
                h.update(&chunk);
                expected += 1;
            }
        }
        Ok(h.finish())
    })
}

fn rss_summary() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let mut hwm = None;
        let mut rss = None;
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("VmHWM:") {
                hwm = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("VmRSS:") {
                rss = Some(v.trim().to_string());
            }
        }
        if let (Some(h), Some(r)) = (hwm, rss) {
            return format!("peak RSS={h}, cur RSS={r}");
        }
    }
    "RSS unavailable".into()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Minimal FIPS 180-4 SHA-256 so the example needs no extra crate dependency.
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}
