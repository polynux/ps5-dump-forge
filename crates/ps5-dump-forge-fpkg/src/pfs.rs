//! The package's outer layers, read on demand: FIH, the CNT header and entry table, the outer
//! PFS's 64 KiB blocks (decrypted when native, checked against `imagedigs`). Unlike the vendored
//! `cnt::read`/`outer::open`, every count and offset is checked before anything is allocated.

use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ps5upload_fpkg::crypto::sha3;
use ps5upload_fpkg::outer::{Dinode, PER_INDIRECT};
use ps5upload_fpkg::xts::{SIGNED_SECTOR_FLAG, Xts};
use ps5upload_fpkg::{BLOCK, ReadSeek, Result};

use crate::{CORRUPT, NOT_PS5, RETAIL, err};

const FIH_LEN: usize = 0x100;
const CNT_HEADER: usize = 0x1000;
const CNT_MAGIC: u32 = 0x7F43_4E54;
const CNT_ENTRY_LEN: u64 = 0x20;
/// Real packages carry a few dozen.
const MAX_CNT_ENTRIES: u32 = 4096;
/// A Kraken block's stored bytes span at most nine outer blocks, so a sequential read decodes each once.
// ponytail: 16-slot ring (1 MiB), no LRU; widen if random reads ever thrash it
const OUTER_CACHE: usize = 16;
const SUPERBLOCK_MAGIC: u64 = 20_130_315;
const ICV: std::ops::Range<usize> = 0x380..0x3A0;
const SIGNED_REGION: usize = 0x5A0;

pub(crate) fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

pub(crate) fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// The package file; every read is checked against its length first.
pub(crate) struct Pkg {
    file: Box<dyn ReadSeek>,
    pub len: u64,
}

impl Pkg {
    pub fn new(file: Box<dyn ReadSeek>, len: u64) -> Self {
        Self { file, len }
    }

    pub fn into_file(self) -> Box<dyn ReadSeek> {
        self.file
    }

    pub fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let fits = off
            .checked_add(buf.len() as u64)
            .is_some_and(|end| end <= self.len);
        if !fits {
            return Err(err(
                CORRUPT,
                format!(
                    "a read of {} bytes at {off:#x} runs past the package's end {:#x} (truncated?)",
                    buf.len(),
                    self.len
                ),
            ));
        }
        self.file.seek(SeekFrom::Start(off))?;
        self.file.read_exact(buf)?;
        Ok(())
    }
}

/// Positional, lock-free reads over a package backing store.
pub(crate) trait ReadAt: Send + Sync {
    fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl ReadAt for std::fs::File {
    #[cfg(unix)]
    fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, buf, off)
    }

    #[cfg(windows)]
    fn read_exact_at(&self, off: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let mut at = off;
        while !buf.is_empty() {
            let n = std::os::windows::fs::FileExt::seek_read(self, buf, at)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            at += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

impl ReadAt for Vec<u8> {
    fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "offset overflow",
            ));
        };
        let (Ok(start), Ok(end)) = (usize::try_from(off), usize::try_from(end)) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "offset out of range",
            ));
        };
        let Some(src) = self.get(start..end) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        };
        buf.copy_from_slice(src);
        Ok(())
    }
}

/// Shared positional package handle; every read is checked against its length first.
#[derive(Clone)]
pub(crate) struct PkgAt {
    file: Arc<dyn ReadAt>,
    pub len: u64,
}

impl PkgAt {
    pub fn new(file: Arc<dyn ReadAt>, len: u64) -> Self {
        Self { file, len }
    }

    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let fits = off
            .checked_add(buf.len() as u64)
            .is_some_and(|end| end <= self.len);
        if !fits {
            return Err(err(
                CORRUPT,
                format!(
                    "a read of {} bytes at {off:#x} runs past the package's end {:#x} (truncated?)",
                    buf.len(),
                    self.len
                ),
            ));
        }
        self.file.read_exact_at(off, buf)?;
        Ok(())
    }
}

/// `Read + Seek` cursor over a [`PkgAt`], used once during open.
pub(crate) struct CursorAt {
    pkg: PkgAt,
    pos: u64,
}

impl CursorAt {
    pub fn new(pkg: PkgAt) -> Self {
        Self { pkg, pos: 0 }
    }
}

impl Read for CursorAt {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.pkg.len || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.pkg.len - self.pos).min(buf.len() as u64) as usize;
        self.pkg.file.read_exact_at(self.pos, &mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for CursorAt {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.pkg.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| io::Error::other("seek out of range"))?;
        Ok(self.pos)
    }
}

/// Bitmap of outer blocks whose SHA3 digest already matched `imagedigs`.
pub(crate) struct VerifiedBlocks {
    bits: Box<[AtomicU64]>,
    count: u64,
}

impl VerifiedBlocks {
    pub fn new(count: u64) -> Self {
        let words = (count as usize).div_ceil(64);
        let bits = (0..words).map(|_| AtomicU64::new(0)).collect();
        Self { bits, count }
    }

    pub fn is_verified(&self, index: u64) -> bool {
        if index >= self.count {
            return false;
        }
        let idx = index as usize;
        self.bits[idx >> 6].load(Ordering::Relaxed) & (1u64 << (idx & 63)) != 0
    }

    pub fn mark_verified(&self, index: u64) {
        if index >= self.count {
            return;
        }
        let idx = index as usize;
        self.bits[idx >> 6].fetch_or(1u64 << (idx & 63), Ordering::Relaxed);
    }

    pub fn clear(&self) {
        for word in &self.bits {
            word.store(0, Ordering::Relaxed);
        }
    }
}

pub(crate) struct Header {
    pub pfs_offset: u64,
    pub outer_blocks: u64,
    pub sb_index: u64,
    pub game_digest: [u8; 32],
    pub cnt_offset: u64,
    pub meta_base: u64,
    pub format_version: u16,
}

pub(crate) fn header(pkg: &mut Pkg) -> Result<Header> {
    if pkg.len < FIH_LEN as u64 {
        return Err(err(
            NOT_PS5,
            format!("{} bytes, shorter than a package header", pkg.len),
        ));
    }
    let mut head = [0u8; FIH_LEN];
    pkg.read_at(0, &mut head)?;
    match &head[0..4] {
        b"\x7FFIH" => {}
        b"\x7FCNT" => {
            return Err(err(NOT_PS5, "this is a PS4 package (\\x7FCNT at offset 0)"));
        }
        _ => return Err(err(NOT_PS5, "no \\x7FFIH magic at offset 0")),
    }
    let fih = ps5upload_fpkg::fih::parse(&head)?;
    if !fih.is_debug() {
        return Err(err(
            RETAIL,
            format!(
                "the header's signed byte is {:#04x} (debug packages carry 0x00); retail \
                 packages are out of scope",
                fih.signed_byte
            ),
        ));
    }
    let bad = |what: String| Err(err(CORRUPT, what));
    if fih.pfs_offset < FIH_LEN as u64 || !fih.pfs_offset.is_multiple_of(BLOCK) {
        return bad(format!("outer image offset {:#x}", fih.pfs_offset));
    }
    if fih.pfs_size == 0 || !fih.pfs_size.is_multiple_of(BLOCK) {
        return bad(format!(
            "outer image size {:#x} is not a whole number of blocks",
            fih.pfs_size
        ));
    }
    if fih
        .pfs_offset
        .checked_add(fih.pfs_size)
        .is_none_or(|e| e > pkg.len)
    {
        return bad(format!(
            "the outer image ({:#x} bytes at {:#x}) runs past the package's end {:#x} (truncated?)",
            fih.pfs_size, fih.pfs_offset, pkg.len
        ));
    }
    let outer_blocks = fih.pfs_size / BLOCK;
    if outer_blocks > u64::from(u32::MAX) {
        return bad(format!("{outer_blocks} outer blocks"));
    }
    let sb_abs = le64(&head, 0x20);
    let sb_rel = sb_abs.checked_sub(fih.pfs_offset);
    let Some(sb_index) = sb_rel
        .filter(|r| r.is_multiple_of(BLOCK))
        .map(|r| r / BLOCK)
        .filter(|&i| i < outer_blocks)
    else {
        return bad(format!(
            "the header's superblock offset {sb_abs:#x} is outside the outer image"
        ));
    };
    if fih
        .cnt_offset
        .checked_add(CNT_HEADER as u64)
        .is_none_or(|e| e > pkg.len)
    {
        return bad(format!(
            "the container offset {:#x} is past the package's end {:#x} (truncated?)",
            fih.cnt_offset, pkg.len
        ));
    }
    if le64(&head, 0x60) != BLOCK {
        return bad(format!("header block size {:#x}", le64(&head, 0x60)));
    }
    Ok(Header {
        pfs_offset: fih.pfs_offset,
        outer_blocks,
        sb_index,
        game_digest: fih.game_digest,
        cnt_offset: fih.cnt_offset,
        meta_base: u64::from(le32(&head, 0x50)) * BLOCK,
        format_version: fih.format_version,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub id: u32,
    pub flags1: u32,
    pub flags2: u32,
    /// Absolute offset in the package.
    pub at: u64,
    pub size: u64,
    /// The stored table row: a protected entry's key depends on it.
    pub row: [u8; 32],
}

pub(crate) struct Container {
    pub content_id: String,
    pub content_type: u32,
    pub entries: Vec<Entry>,
}

impl Container {
    pub fn entry(&self, id: u32) -> Option<Entry> {
        self.entries.iter().copied().find(|e| e.id == id)
    }
}

/// The container's header and entry table; payloads stay on disk.
pub(crate) fn container(pkg: &mut Pkg, cnt_offset: u64) -> Result<Container> {
    let mut head = vec![0u8; CNT_HEADER];
    pkg.read_at(cnt_offset, &mut head)?;
    if be32(&head, 0) != CNT_MAGIC {
        return Err(err(
            CORRUPT,
            format!("no \\x7FCNT container at {cnt_offset:#x}"),
        ));
    }
    let count = be32(&head, 0x10);
    if count > MAX_CNT_ENTRIES {
        return Err(err(
            CORRUPT,
            format!("the container claims {count} entries (at most {MAX_CNT_ENTRIES} accepted)"),
        ));
    }
    let table = u64::from(be32(&head, 0x18));
    let mut rows = vec![0u8; count as usize * CNT_ENTRY_LEN as usize];
    let table_at = cnt_offset
        .checked_add(table)
        .ok_or_else(|| err(CORRUPT, "the container's entry table offset overflows"))?;
    pkg.read_at(table_at, &mut rows)?;
    let mut entries = Vec::with_capacity(count as usize);
    for row in rows.as_chunks::<{ CNT_ENTRY_LEN as usize }>().0 {
        let id = be32(row, 0);
        let offset = u64::from(be32(row, 16));
        let size = u64::from(be32(row, 20));
        let at = cnt_offset + offset; // u64 + u32 cannot overflow once cnt_offset fits the file
        if at.checked_add(size).is_none_or(|e| e > pkg.len) {
            return Err(err(
                CORRUPT,
                format!("container entry {id:#06x} runs past the package's end (truncated?)"),
            ));
        }
        entries.push(Entry {
            id,
            flags1: be32(row, 8),
            flags2: be32(row, 12),
            at,
            size,
            row: *row,
        });
    }
    let content_id = String::from_utf8_lossy(&head[0x40..0x64])
        .trim_end_matches('\0')
        .to_string();
    Ok(Container {
        content_id,
        content_type: be32(&head, 0x74),
        entries,
    })
}

pub(crate) struct Superblock {
    pub dinode_count: u64,
    pub inode_table_block: u64,
    pub inode_table_digest: [u8; 32],
    pub seed: [u8; 16],
    pub plaintext: bool,
}

/// The vendored parser is crate-private.
pub(crate) fn superblock(sb: &[u8]) -> Result<Superblock> {
    if sb.len() < SIGNED_REGION || le64(sb, 0) != 2 || le64(sb, 8) != SUPERBLOCK_MAGIC {
        return Err(err(CORRUPT, "outer superblock version/magic mismatch"));
    }
    let mut zeroed = sb[..SIGNED_REGION].to_vec();
    zeroed[ICV].fill(0);
    if sha3(&zeroed) != sb[ICV] {
        return Err(err(CORRUPT, "outer superblock ICV mismatch"));
    }
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&sb[0x370..0x380]);
    let mut inode_table_digest = [0u8; 32];
    inode_table_digest.copy_from_slice(&sb[0xB8..0xD8]);
    Ok(Superblock {
        dinode_count: le64(sb, 0x30),
        inode_table_block: u64::from(le32(sb, 0xD8)),
        inode_table_digest,
        seed,
        plaintext: seed == ps5upload_fpkg::PLAINTEXT_MARKER,
    })
}

/// The outer image as blocks: read, decrypted when native, checked against `imagedigs`.
pub(crate) struct Outer {
    pub pkg: Pkg,
    pfs_offset: u64,
    pub blocks: u64,
    sb_index: u64,
    /// `imagedigs`: 32 bytes per block, byte-reversed.
    digests_at: u64,
    xts: Option<Xts>,
    cache: Vec<(u64, Vec<u8>)>,
    next: usize,
    /// (first block, its window of `imagedigs`).
    digests: (u64, Vec<u8>),
    verified: VerifiedBlocks,
}

/// Digests read at once (64 KiB): a far 32-byte read per block breaks a disk's read-ahead (issue #71).
const DIGEST_WINDOW: u64 = 2048;
/// Back-to-back outer blocks read in one call (1 MiB).
const RUN_BLOCKS: usize = 16;

impl Outer {
    pub fn new(pkg: Pkg, h: &Header, digests_at: u64, xts: Option<Xts>) -> Self {
        Self {
            pkg,
            pfs_offset: h.pfs_offset,
            blocks: h.outer_blocks,
            sb_index: h.sb_index,
            digests_at,
            xts,
            cache: Vec::with_capacity(OUTER_CACHE),
            next: 0,
            digests: (0, Vec::new()),
            verified: VerifiedBlocks::new(h.outer_blocks),
        }
    }

    pub fn set_xts(&mut self, xts: Option<Xts>) {
        self.xts = xts;
        self.cache.clear();
        self.verified.clear();
    }

    /// Block `index`'s plaintext, `None` when no reading matches its digest (wrong key, damage).
    /// A native block tries both sector numberings: Sony signs some blocks before the superblock.
    /// Plaintext blocks that already passed `imagedigs` are not hashed again.
    pub fn try_load(&mut self, index: u64) -> Result<Option<Vec<u8>>> {
        if index >= self.blocks {
            return Err(err(
                CORRUPT,
                format!(
                    "outer block {index} is past the image's {} blocks",
                    self.blocks
                ),
            ));
        }
        let plain_block = self.xts.is_none() || index == self.sb_index;
        if plain_block && self.verified.is_verified(index) {
            let mut raw = vec![0u8; BLOCK as usize];
            self.pkg
                .read_at(self.pfs_offset + index * BLOCK, &mut raw)?;
            return Ok(Some(raw));
        }
        let (raw, want) = self.load_raw(index)?;
        let out = plaintext(self.xts.as_ref(), self.sb_index, index, raw, &want);
        if plain_block && out.is_some() {
            self.verified.mark_verified(index);
        }
        Ok(out)
    }

    fn load_raw(&mut self, index: u64) -> Result<(Vec<u8>, [u8; 32])> {
        let mut raw = vec![0u8; BLOCK as usize];
        self.pkg
            .read_at(self.pfs_offset + index * BLOCK, &mut raw)?;
        Ok((raw, self.digest(index)?))
    }

    /// The digest block `index` (below `blocks`) must have.
    fn digest(&mut self, index: u64) -> Result<[u8; 32]> {
        let (first, held) = &self.digests;
        if index < *first || index - first >= held.len() as u64 / 32 {
            let first = index - index % DIGEST_WINDOW;
            let mut held = vec![0u8; (DIGEST_WINDOW.min(self.blocks - first) * 32) as usize];
            self.pkg.read_at(self.digests_at + first * 32, &mut held)?;
            self.digests = (first, held);
        }
        let at = ((index - self.digests.0) * 32) as usize;
        let mut want: [u8; 32] = self.digests.1[at..at + 32].try_into().expect("32 bytes");
        want.reverse();
        Ok(want)
    }

    /// [`Outer::block`] for many blocks, uncached, checked on every core.
    pub fn blocks(&mut self, indices: &[u64]) -> Result<Vec<Vec<u8>>> {
        for &index in indices {
            if index >= self.blocks {
                return Err(err(
                    CORRUPT,
                    format!(
                        "outer block {index} is past the image's {} blocks",
                        self.blocks
                    ),
                ));
            }
        }
        let mut loaded = Vec::with_capacity(indices.len());
        let mut k = 0;
        while k < indices.len() {
            let mut j = k + 1;
            while j < indices.len() && j - k < RUN_BLOCKS && indices[j] == indices[j - 1] + 1 {
                j += 1;
            }
            let mut run = vec![0u8; (j - k) * BLOCK as usize];
            self.pkg
                .read_at(self.pfs_offset + indices[k] * BLOCK, &mut run)?;
            for (raw, &index) in run.chunks(BLOCK as usize).zip(&indices[k..j]) {
                let plain_block = self.xts.is_none() || index == self.sb_index;
                let want = if plain_block && self.verified.is_verified(index) {
                    None
                } else {
                    Some(self.digest(index)?)
                };
                loaded.push((index, raw.to_vec(), want));
            }
            k = j;
        }
        let (xts, sb_index, verified) = (self.xts.as_ref(), self.sb_index, &self.verified);
        crate::par_map(loaded, |(index, raw, want)| {
            let Some(want) = want else {
                return Ok(raw);
            };
            let plain_block = xts.is_none() || index == sb_index;
            let out = plaintext(xts, sb_index, index, raw, &want).ok_or_else(|| {
                err(
                    CORRUPT,
                    format!("outer block {index} does not match its imagedigs entry"),
                )
            })?;
            if plain_block {
                verified.mark_verified(index);
            }
            Ok(out)
        })
        .into_iter()
        .collect()
    }

    pub fn block(&mut self, index: u64) -> Result<&[u8]> {
        if let Some(pos) = self.cache.iter().position(|(i, _)| *i == index) {
            return Ok(&self.cache[pos].1);
        }
        let Some(plain) = self.try_load(index)? else {
            return Err(err(
                CORRUPT,
                format!("outer block {index} does not match its imagedigs entry"),
            ));
        };
        let slot = if self.cache.len() < OUTER_CACHE {
            self.cache.push((index, plain));
            self.cache.len() - 1
        } else {
            let slot = self.next;
            self.cache[slot] = (index, plain);
            self.next = (slot + 1) % OUTER_CACHE;
            slot
        };
        Ok(&self.cache[slot].1)
    }
}

static NEXT_OUTER_ID: AtomicU64 = AtomicU64::new(1);

struct OuterScratch {
    raw: Vec<u8>,
    pt: Vec<u8>,
    digest_owner: u64,
    digest_first: u64,
    digests: Vec<u8>,
}

thread_local! {
    static OUTER_SCRATCH: RefCell<OuterScratch> = const {
        RefCell::new(OuterScratch {
            raw: Vec::new(),
            pt: Vec::new(),
            digest_owner: 0,
            digest_first: 0,
            digests: Vec::new(),
        })
    };
}

/// Concurrent (`Send + Sync`) outer image reader using positional I/O and a verified-block bitmap.
pub(crate) struct SharedOuter {
    id: u64,
    pub pkg: PkgAt,
    pfs_offset: u64,
    pub blocks: u64,
    sb_index: u64,
    digests_at: u64,
    xts: Option<Xts>,
    verified: VerifiedBlocks,
}

impl SharedOuter {
    pub fn from_outer(outer: Outer, pkg: PkgAt) -> Self {
        Self {
            id: NEXT_OUTER_ID.fetch_add(1, Ordering::Relaxed),
            pkg,
            pfs_offset: outer.pfs_offset,
            blocks: outer.blocks,
            sb_index: outer.sb_index,
            digests_at: outer.digests_at,
            xts: outer.xts,
            verified: outer.verified,
        }
    }

    fn digest_in(&self, s: &mut OuterScratch, index: u64) -> Result<[u8; 32]> {
        let held = s.digests.len() as u64 / 32;
        if s.digest_owner != self.id || index < s.digest_first || index - s.digest_first >= held {
            let first = index - index % DIGEST_WINDOW;
            let count = DIGEST_WINDOW.min(self.blocks - first);
            s.digest_owner = 0;
            s.digests.resize((count * 32) as usize, 0);
            self.pkg
                .read_at(self.digests_at + first * 32, &mut s.digests)?;
            s.digest_owner = self.id;
            s.digest_first = first;
        }
        let at = ((index - s.digest_first) * 32) as usize;
        let mut want: [u8; 32] = s.digests[at..at + 32].try_into().expect("32 bytes");
        want.reverse();
        Ok(want)
    }

    /// Read `buf.len()` bytes at `off` from `file`. Plaintext blocks are verified against
    /// `imagedigs` at most once per open; contiguous already-verified blocks are read directly.
    pub fn read_file(&self, file: &OuterFile, off: u64, buf: &mut [u8]) -> Result<()> {
        if off
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > file.size)
        {
            return Err(err(
                CORRUPT,
                format!(
                    "a read of {} bytes at {off:#x} runs past an outer file of {:#x} bytes",
                    buf.len(),
                    file.size
                ),
            ));
        }
        if buf.is_empty() {
            return Ok(());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let at = off + done as u64;
            let map_idx = (at / BLOCK) as usize;
            let blk = u64::from(file.map[map_idx]);
            if blk >= self.blocks {
                return Err(err(
                    CORRUPT,
                    format!(
                        "outer block {blk} is past the image's {} blocks",
                        self.blocks
                    ),
                ));
            }
            let within = (at % BLOCK) as usize;
            let plain_block = self.xts.is_none() || blk == self.sb_index;
            if plain_block && self.verified.is_verified(blk) {
                let mut run_bytes = (BLOCK as usize - within).min(buf.len() - done);
                let mut next_map = map_idx + 1;
                let mut prev_blk = blk;
                while done + run_bytes < buf.len() {
                    let next_blk = u64::from(file.map[next_map]);
                    let next_plain = self.xts.is_none() || next_blk == self.sb_index;
                    if next_blk != prev_blk + 1
                        || !next_plain
                        || !self.verified.is_verified(next_blk)
                    {
                        break;
                    }
                    let add = (BLOCK as usize).min(buf.len() - done - run_bytes);
                    run_bytes += add;
                    prev_blk = next_blk;
                    next_map += 1;
                }
                self.pkg.read_at(
                    self.pfs_offset + blk * BLOCK + within as u64,
                    &mut buf[done..done + run_bytes],
                )?;
                done += run_bytes;
                continue;
            }
            let mut run_blocks = 1usize;
            let mut run_bytes = (BLOCK as usize - within).min(buf.len() - done);
            while done + run_bytes < buf.len() && run_blocks < RUN_BLOCKS {
                let next_blk = u64::from(file.map[map_idx + run_blocks]);
                let next_plain = self.xts.is_none() || next_blk == self.sb_index;
                if next_blk != blk + run_blocks as u64
                    || next_blk >= self.blocks
                    || (next_plain && self.verified.is_verified(next_blk))
                {
                    break;
                }
                run_bytes += (BLOCK as usize).min(buf.len() - done - run_bytes);
                run_blocks += 1;
            }
            OUTER_SCRATCH.with(|cell| -> Result<()> {
                let mut s = cell.borrow_mut();
                s.raw.resize(run_blocks * BLOCK as usize, 0);
                self.pkg
                    .read_at(self.pfs_offset + blk * BLOCK, &mut s.raw)?;
                let mut out_pos = done;
                for k in 0..run_blocks {
                    let cur_blk = blk + k as u64;
                    let want = self.digest_in(&mut s, cur_blk)?;
                    let from = if k == 0 { within } else { 0 };
                    let n = (BLOCK as usize - from).min(buf.len() - out_pos);
                    let cur_plain = self.xts.is_none() || cur_blk == self.sb_index;
                    let raw_start = k * BLOCK as usize;
                    let raw_end = raw_start + BLOCK as usize;
                    if cur_plain {
                        if sha3(&s.raw[raw_start..raw_end]) != want {
                            return Err(err(
                                CORRUPT,
                                format!("outer block {cur_blk} does not match its imagedigs entry"),
                            ));
                        }
                        self.verified.mark_verified(cur_blk);
                        buf[out_pos..out_pos + n]
                            .copy_from_slice(&s.raw[raw_start + from..raw_start + from + n]);
                    } else {
                        let xts = self.xts.as_ref().expect("native xts");
                        let OuterScratch { raw, pt, .. } = &mut *s;
                        if pt.len() != BLOCK as usize {
                            pt.resize(BLOCK as usize, 0);
                        }
                        let (first, second) = if cur_blk < self.sb_index {
                            (cur_blk, SIGNED_SECTOR_FLAG | cur_blk)
                        } else {
                            (SIGNED_SECTOR_FLAG | cur_blk, cur_blk)
                        };
                        let mut matched = false;
                        for sector in [first, second] {
                            pt.copy_from_slice(&raw[raw_start..raw_end]);
                            xts.decrypt(sector, pt);
                            if sha3(pt) == want {
                                buf[out_pos..out_pos + n].copy_from_slice(&pt[from..from + n]);
                                matched = true;
                                break;
                            }
                        }
                        if !matched {
                            return Err(err(
                                CORRUPT,
                                format!("outer block {cur_blk} does not match its imagedigs entry"),
                            ));
                        }
                    }
                    out_pos += n;
                }
                Ok(())
            })?;
            done += run_bytes;
        }
        Ok(())
    }
}

/// See [`Outer::try_load`].
fn plaintext(
    xts: Option<&Xts>,
    sb_index: u64,
    index: u64,
    raw: Vec<u8>,
    want: &[u8; 32],
) -> Option<Vec<u8>> {
    let Some(xts) = xts.filter(|_| index != sb_index) else {
        return (sha3(&raw) == *want).then_some(raw);
    };
    let (first, second) = if index < sb_index {
        (index, SIGNED_SECTOR_FLAG | index)
    } else {
        (SIGNED_SECTOR_FLAG | index, index)
    };
    for sector in [first, second] {
        let mut pt = raw.clone();
        xts.decrypt(sector, &mut pt);
        if sha3(&pt) == *want {
            return Some(pt);
        }
    }
    None
}

/// A file of the outer PFS: the outer block behind each of its 64 KiB (6.4 MB for a 100 GB image).
pub(crate) struct OuterFile {
    pub size: u64,
    map: Vec<u32>,
}

impl OuterFile {
    /// Map `node`'s blocks, each indirect table checked against its parent's digest. Every table
    /// read adds a block or fails, so the walk is bounded by the file's block count.
    pub fn map(outer: &mut Outer, node: &Dinode, what: &str) -> Result<Self> {
        let need = node.size.div_ceil(BLOCK);
        if need > outer.blocks {
            return Err(err(
                CORRUPT,
                format!(
                    "{what} claims {} bytes, more than the outer image holds",
                    node.size
                ),
            ));
        }
        let mut map = Vec::with_capacity(need as usize);
        for d in node.direct.iter().take(need.min(12) as usize) {
            push_block(outer, &mut map, d.block, what)?;
        }
        for (level, table) in node.indirect.iter().enumerate() {
            if map.len() as u64 >= need {
                break;
            }
            if table.block == 0 {
                break;
            }
            walk_table(
                outer,
                table.block,
                level,
                &table.digest,
                need,
                &mut map,
                what,
            )?;
        }
        if (map.len() as u64) < need {
            return Err(err(
                CORRUPT,
                format!(
                    "{what}'s block map covers {} of its {need} blocks",
                    map.len()
                ),
            ));
        }
        Ok(Self {
            size: node.size,
            map,
        })
    }

    /// The outer blocks behind bytes `range` (clipped).
    pub fn outer_blocks(&self, range: std::ops::Range<u64>) -> impl Iterator<Item = u64> + '_ {
        let first = (range.start / BLOCK) as usize;
        let last = if range.is_empty() {
            first
        } else {
            (range.end.min(self.size).div_ceil(BLOCK) as usize).max(first)
        };
        self.map[first.min(self.map.len())..last.min(self.map.len())]
            .iter()
            .map(|&i| u64::from(i))
    }

    pub fn read(&self, outer: &mut Outer, off: u64, buf: &mut [u8]) -> Result<()> {
        if off
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(err(
                CORRUPT,
                format!(
                    "a read of {} bytes at {off:#x} runs past an outer file of {:#x} bytes",
                    buf.len(),
                    self.size
                ),
            ));
        }
        let first = (off / BLOCK) as usize;
        let last = (off + buf.len() as u64).div_ceil(BLOCK) as usize;
        // ponytail: the edge blocks of a long read may be loaded twice (once more by the next read)
        if last - first > 2 {
            let indices: Vec<u64> = self.map[first..last]
                .iter()
                .map(|&i| u64::from(i))
                .collect();
            let blocks = outer.blocks(&indices)?;
            let within = (off % BLOCK) as usize;
            let mut done = 0usize;
            for (k, block) in blocks.iter().enumerate() {
                let from = if k == 0 { within } else { 0 };
                let n = (BLOCK as usize - from).min(buf.len() - done);
                buf[done..done + n].copy_from_slice(&block[from..from + n]);
                done += n;
            }
            return Ok(());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let at = off + done as u64;
            let index = self.map[(at / BLOCK) as usize];
            let within = (at % BLOCK) as usize;
            let n = (BLOCK as usize - within).min(buf.len() - done);
            let block = outer.block(u64::from(index))?;
            buf[done..done + n].copy_from_slice(&block[within..within + n]);
            done += n;
        }
        Ok(())
    }
}

fn push_block(outer: &Outer, map: &mut Vec<u32>, block: u32, what: &str) -> Result<()> {
    if u64::from(block) >= outer.blocks {
        return Err(err(
            CORRUPT,
            format!("{what} points at outer block {block}, past the image"),
        ));
    }
    map.push(block);
    Ok(())
}

fn walk_table(
    outer: &mut Outer,
    block: u32,
    level: usize,
    digest: &[u8; 32],
    need: u64,
    map: &mut Vec<u32>,
    what: &str,
) -> Result<()> {
    if u64::from(block) >= outer.blocks {
        return Err(err(
            CORRUPT,
            format!("{what}'s indirect table at block {block} is past the image"),
        ));
    }
    let table = outer.block(u64::from(block))?.to_vec();
    if sha3(&table) != *digest {
        return Err(err(
            CORRUPT,
            format!("{what}'s indirect table at block {block} does not match its record"),
        ));
    }
    for slot in 0..PER_INDIRECT {
        if map.len() as u64 >= need {
            break;
        }
        let at = slot * 36;
        let child = le32(&table, at + 32);
        if child == 0 {
            return Err(err(
                CORRUPT,
                format!("{what}'s indirect table at block {block} ends early"),
            ));
        }
        if level == 0 {
            push_block(outer, map, child, what)?;
        } else {
            let mut record = [0u8; 32];
            record.copy_from_slice(&table[at..at + 32]);
            walk_table(outer, child, level - 1, &record, need, map, what)?;
        }
    }
    Ok(())
}
