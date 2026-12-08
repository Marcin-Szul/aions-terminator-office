// darkstar-header-v1 | AUTHOR: Klaudia (claude-freelance, ai-left-1) | 2026-12-08 | AIONS-Engram: zero-copy mmap CPU-RAM fact/vector socket
//! # AIONS-Engram (prototype)
//!
//! A read-only store (safe owned aligned buffer by default, optional zero-copy mmap) that maps **normalized exact phrases** and **content-word
//! bi-grams / tri-grams** of a prompt to domain facts and optional quantized residual vectors. It lives in host
//! DDR4 (page cache) and uses **zero GPU VRAM**. Lookup is deterministic: same file + same prompt gives the
//! same ranked hits.
//!
//! ## File format `AENG` v1 (little-endian; every section 64-byte aligned)
//! ```text
//! 0    magic "AENG"            4    version u32 (=1)        8    flags u32 (bit0 = residual vectors)
//! 12   hidden u32 (0 | 2048)   16   vocab u32 (248320)      20   rank u32 (residual rows per fact, 0|1)
//! 24   n_facts u32             28   n_entries u32           32   index_slots u32 (power of two)
//! 36   n_vectors u32
//! 40   off_index u64  48 len_index u64   56 off_facts u64  64 len_facts u64
//! 72   off_arena u64  80 len_arena u64   88 off_vec u64    96 len_vec u64
//! 104  body_sha256 [32]  (SHA-256 of bytes[192..])
//! 136  header_sha256 [32] (SHA-256 of bytes[0..136])
//! 168  zero padding to 192
//! index : index_slots x 16 B  { key_hash u64, fact u32, weight u16, kind u8, 0u8 }  (key_hash 0 = empty)
//! facts : n_facts x 32 B      { text_off u32, text_len u32, key_off u32, key_len u32, domain u16, flags u16,
//!                               vec_idx u32 (u32::MAX = none), reserved u64 = 0 }
//! arena : UTF-8 strings
//! vec   : f32 scale[n_vectors] (padded to 64) then i8 q[n_vectors][rank][hidden]
//! ```
//! Keys are FNV-1a 64 over `kind || 0xFF || tokens joined by ' '` (domain-separated by kind), open-addressed
//! with linear probing at load factor <= 0.5. All reads go through bounds-checked `from_le_bytes` on byte slices,
//! so the store never forms an unaligned typed pointer (alignment-safe by construction); offsets are still
//! required to be 64-byte aligned so a future SIMD / typed view stays valid.

use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"AENG";
pub const FORMAT_VERSION: u32 = 1;
pub const HEADER_LEN: usize = 192;
pub const ALIGN: usize = 64;
/// Qwen3.6-35B-A3B residual width / vocab (MiMi). The vocab is informational (the store is text-keyed).
pub const QWEN36_HIDDEN: u32 = 2048;
pub const QWEN36_VOCAB: u32 = 248_320;
pub const MAX_PHRASE_TOKENS: usize = 8;

const SLOT_LEN: usize = 16;
const FACT_LEN: usize = 32;
const NO_VEC: u32 = u32::MAX;
const FLAG_VECTORS: u32 = 1;
const H_BODY_SHA: usize = 104;
const H_HEADER_SHA: usize = 136;
const H_END: usize = 168;

/// Kind of index key (part of the hash, so a 2-token phrase and a bigram never collide by construction).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum KeyKind {
    Phrase = 1,
    Bigram = 2,
    Trigram = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Domain {
    Other = 0,
    AionsArchitecture = 1,
    FedoraCli = 2,
    UkTax = 3,
    UkCompany = 4,
    ProxmoxZfs = 5,
    GpuInference = 6,
}

impl Domain {
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Other => "other",
            Domain::AionsArchitecture => "aions_architecture",
            Domain::FedoraCli => "fedora_cli",
            Domain::UkTax => "uk_tax",
            Domain::UkCompany => "uk_company",
            Domain::ProxmoxZfs => "proxmox_zfs",
            Domain::GpuInference => "gpu_inference",
        }
    }
    pub fn parse(s: &str) -> Option<Domain> {
        match s {
            "other" => Some(Domain::Other),
            "aions_architecture" => Some(Domain::AionsArchitecture),
            "fedora_cli" => Some(Domain::FedoraCli),
            "uk_tax" => Some(Domain::UkTax),
            "uk_company" => Some(Domain::UkCompany),
            "proxmox_zfs" => Some(Domain::ProxmoxZfs),
            "gpu_inference" => Some(Domain::GpuInference),
            _ => None,
        }
    }
    fn from_u16(v: u16) -> Option<Domain> {
        match v {
            0 => Some(Domain::Other),
            1 => Some(Domain::AionsArchitecture),
            2 => Some(Domain::FedoraCli),
            3 => Some(Domain::UkTax),
            4 => Some(Domain::UkCompany),
            5 => Some(Domain::ProxmoxZfs),
            6 => Some(Domain::GpuInference),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum EngramError {
    Io(std::io::Error),
    TooShort(usize),
    BadMagic,
    BadVersion(u32),
    HeaderChecksum,
    BodyChecksum,
    Misaligned(&'static str),
    OutOfBounds(&'static str),
    Corrupt(String),
    Build(String),
    /// The SHA-256 of the whole image does not match the caller's out-of-file pin.
    ExpectedDigest,
    /// A header dimension, count or offset overflowed while computing a section size.
    Overflow(&'static str),
}

impl fmt::Display for EngramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngramError::Io(e) => write!(f, "io: {e}"),
            EngramError::TooShort(n) => write!(f, "file too short: {n} bytes"),
            EngramError::BadMagic => write!(f, "bad magic (not an AENG file)"),
            EngramError::BadVersion(v) => write!(f, "unsupported format version {v}"),
            EngramError::HeaderChecksum => write!(f, "header SHA-256 mismatch"),
            EngramError::BodyChecksum => write!(f, "body SHA-256 mismatch"),
            EngramError::Misaligned(s) => write!(f, "section {s} not {ALIGN}-byte aligned"),
            EngramError::OutOfBounds(s) => write!(f, "section {s} out of bounds"),
            EngramError::Corrupt(s) => write!(f, "corrupt: {s}"),
            EngramError::Build(s) => write!(f, "build: {s}"),
            EngramError::ExpectedDigest => write!(f, "file SHA-256 does not match the expected (out-of-file) digest"),
            EngramError::Overflow(s) => write!(f, "arithmetic overflow in {s}"),
        }
    }
}

impl std::error::Error for EngramError {}

impl From<std::io::Error> for EngramError {
    fn from(e: std::io::Error) -> Self {
        EngramError::Io(e)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Normalization + hashing
// ---------------------------------------------------------------------------------------------------------------

fn fold_char(c: char) -> char {
    match c {
        'ą' => 'a',
        'ć' => 'c',
        'ę' => 'e',
        'ł' => 'l',
        'ń' => 'n',
        'ó' => 'o',
        'ś' => 's',
        'ź' | 'ż' => 'z',
        'á' | 'à' | 'â' | 'ä' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ô' | 'ö' | 'ò' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        _ => c,
    }
}

/// Lowercase, fold Polish/Latin diacritics, drop thousands separators inside numbers (`12,570` -> `12570`),
/// keep decimal points inside numbers (`0.5`), keep `£`/`%`, everything else non-alphanumeric becomes a space.
pub fn normalize(text: &str) -> String {
    let chars: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).map(fold_char).collect();
    let mut out = String::with_capacity(chars.len());
    for (i, &c) in chars.iter().enumerate() {
        let prev_digit = i > 0 && chars[i - 1].is_ascii_digit();
        let next_digit = chars.get(i + 1).is_some_and(|n| n.is_ascii_digit());
        if c.is_alphanumeric() || c == '£' || c == '%' {
            out.push(c);
        } else if c == ',' && prev_digit && next_digit {
            // thousands separator: drop
        } else if c == '.' && prev_digit && next_digit {
            out.push('.');
        } else if !out.ends_with(' ') {
            out.push(' ');
        }
    }
    out.trim().to_string()
}

const STOPWORDS: &[&str] = &[
    "a", "an", "the", "of", "to", "in", "on", "for", "and", "or", "is", "are", "be", "by", "with", "at", "as", "it",
    "this", "that", "what", "how", "do", "does", "i", "my", "me", "you", "your", "can", "please", "czy", "jak", "co",
    "to", "jest", "w", "na", "z", "do", "o", "sie", "ile", "jaki", "jaka", "jakie", "mi", "mnie", "prosze", "dla",
    "ze", "ten", "ta", "te",
];

fn is_stopword(t: &str) -> bool {
    STOPWORDS.contains(&t)
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv_feed(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[inline]
fn fnv_start(kind: KeyKind) -> u64 {
    fnv_feed(FNV_OFFSET, &[kind as u8, 0xFF])
}

#[inline]
fn fnv_finish(h: u64) -> u64 {
    if h == 0 {
        1
    } else {
        h
    }
}

/// Hash of `tokens` joined by a single space under `kind` (exactly what lookup computes incrementally).
pub fn key_hash(kind: KeyKind, tokens: &[&str]) -> u64 {
    let mut h = fnv_start(kind);
    for (i, t) in tokens.iter().enumerate() {
        if i > 0 {
            h = fnv_feed(h, b" ");
        }
        h = fnv_feed(h, t.as_bytes());
    }
    fnv_finish(h)
}

fn phrase_weight(n_tokens: usize) -> u16 {
    (4 + 4 * n_tokens) as u16
}

// ---------------------------------------------------------------------------------------------------------------
// Little-endian helpers (bounds are validated at open; slicing still panics-free by construction)
// ---------------------------------------------------------------------------------------------------------------

#[inline]
fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn rd_u64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
#[inline]
fn rd_f32(b: &[u8], o: usize) -> f32 {
    f32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn align_up(n: usize) -> usize {
    n.div_ceil(ALIGN) * ALIGN
}

fn align_up_checked(n: usize) -> Result<usize, EngramError> {
    n.div_ceil(ALIGN).checked_mul(ALIGN).ok_or(EngramError::Overflow("alignment"))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

// ---------------------------------------------------------------------------------------------------------------
// Store (read side)
// ---------------------------------------------------------------------------------------------------------------

/// One 64-byte, 64-aligned block; the unit of [`AlignedBuf`].
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Block([u8; ALIGN]);

/// Owned, immutable, 64-byte-aligned copy of an Engram image (the safe backing).
struct AlignedBuf {
    blocks: Box<[Block]>,
    len: usize,
}

impl AlignedBuf {
    fn from_slice(bytes: &[u8]) -> Result<Self, EngramError> {
        let n_blocks = bytes.len().div_ceil(ALIGN);
        let mut blocks = vec![Block([0u8; ALIGN]); n_blocks].into_boxed_slice();
        for (blk, chunk) in blocks.iter_mut().zip(bytes.chunks(ALIGN)) {
            blk.0[..chunk.len()].copy_from_slice(chunk);
        }
        Ok(AlignedBuf { blocks, len: bytes.len() })
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `Block` is `repr(C)` over `[u8; 64]` with no padding (size 64 == ALIGN), so `blocks` is a
        // contiguous run of `blocks.len() * 64` initialized bytes; `len <= blocks.len() * 64` by construction,
        // and the returned slice borrows `self` immutably (the buffer is never mutated after construction).
        unsafe { std::slice::from_raw_parts(self.blocks.as_ptr().cast::<u8>(), self.len) }
    }
}

enum Backing {
    Mmap(memmap2::Mmap),
    Owned(AlignedBuf),
}

impl Backing {
    fn bytes(&self) -> &[u8] {
        match self {
            Backing::Mmap(m) => m,
            Backing::Owned(v) => v.as_bytes(),
        }
    }
}

/// A validated, read-only Engram file.
pub struct EngramStore {
    backing: Backing,
    hidden: usize,
    rank: usize,
    n_facts: usize,
    n_entries: usize,
    n_vectors: usize,
    mask: usize,
    off_index: usize,
    off_facts: usize,
    off_arena: usize,
    off_vec: usize,
    vec_scales_len: usize,
    header_sha256: [u8; 32],
}

/// Zero-copy view of one quantized residual row: `value[i] = scale * q[i]`.
#[derive(Clone, Copy, Debug)]
pub struct ResidualView<'a> {
    pub scale: f32,
    pub q: &'a [i8],
}

impl ResidualView<'_> {
    pub fn dequantize_into(&self, out: &mut [f32]) {
        for (o, &q) in out.iter_mut().zip(self.q) {
            *o = self.scale * q as f32;
        }
    }
    pub fn dot(&self, x: &[f32]) -> f32 {
        self.scale * self.q.iter().zip(x).map(|(&q, &v)| q as f32 * v).sum::<f32>()
    }
}

#[derive(Clone, Debug)]
pub struct Hit<'a> {
    pub fact_index: u32,
    /// Sum of key weights (phrase 4+4*n, phrase-trigram 4, text-trigram 2, phrase-bigram 2, text-bigram 1).
    pub score: u32,
    /// Distinct prompt keys that matched this fact.
    pub matched_keys: u32,
    pub key: &'a str,
    pub domain: Domain,
    pub text: &'a str,
    pub residual: Option<ResidualView<'a>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngramInfo {
    pub version: u32,
    pub n_facts: usize,
    pub n_entries: usize,
    pub index_slots: usize,
    pub hidden: usize,
    pub rank: usize,
    pub n_vectors: usize,
    pub file_len: usize,
    pub header_sha256: String,
}

impl EngramStore {
    /// **Safe loader (recommended).** Reads the file once into an owned, immutable, 64-byte-aligned heap buffer
    /// and fully validates it. Later writes, truncation or replacement of the file cannot affect the store
    /// (no SIGBUS, no aliasing): integrity is fixed at load time.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EngramError> {
        Self::open_with_expected_sha256(path, None)
    }

    /// Safe loader with an **out-of-file** integrity pin: when `expected_sha256` is `Some`, the SHA-256 of the
    /// whole file must equal it *before* any internal header field is trusted. The in-file header/body hashes only
    /// detect accidental corruption (anyone can re-sign a file); the external pin is what binds the store to a
    /// specific, approved build. Pass the digest printed by `aions-engram build`.
    pub fn open_with_expected_sha256(path: impl AsRef<Path>, expected_sha256: Option<[u8; 32]>) -> Result<Self, EngramError> {
        let bytes = std::fs::read(path)?;
        Self::validate(Backing::Owned(AlignedBuf::from_slice(&bytes)?), expected_sha256)
    }

    /// Validate an in-memory image (tests, embedding). The bytes are copied into an aligned immutable buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, EngramError> {
        Self::from_bytes_with_expected_sha256(bytes, None)
    }

    pub fn from_bytes_with_expected_sha256(bytes: Vec<u8>, expected_sha256: Option<[u8; 32]>) -> Result<Self, EngramError> {
        Self::validate(Backing::Owned(AlignedBuf::from_slice(&bytes)?), expected_sha256)
    }

    /// Zero-copy memory map of `file` (validated exactly like [`EngramStore::open`]).
    ///
    /// # Safety
    /// The caller must guarantee that the underlying file is **not modified, truncated or replaced in place**
    /// for the whole lifetime of the returned store (for example: a read-only, immutable file on a filesystem no
    /// other process writes to). A concurrent truncation raises `SIGBUS`, and a concurrent write changes bytes the
    /// store has already validated and hands out as `&str` / `&[i8]`, which is undefined behaviour in Rust.
    /// Validation happens once at open and cannot protect against later mutation. Use [`EngramStore::open`]
    /// unless the zero-copy property is required and the file is provably immutable.
    pub unsafe fn open_mmap_unchecked(file: &std::fs::File, expected_sha256: Option<[u8; 32]>) -> Result<Self, EngramError> {
        // SAFETY: forwarded to the caller by this function's contract (see `# Safety`).
        let map = unsafe { memmap2::Mmap::map(file)? };
        Self::validate(Backing::Mmap(map), expected_sha256)
    }

    fn validate(backing: Backing, expected_sha256: Option<[u8; 32]>) -> Result<Self, EngramError> {
        let b = backing.bytes();
        if let Some(want) = expected_sha256 {
            if sha256(b) != want {
                return Err(EngramError::ExpectedDigest);
            }
        }
        if b.len() < HEADER_LEN {
            return Err(EngramError::TooShort(b.len()));
        }
        if &b[0..4] != MAGIC {
            return Err(EngramError::BadMagic);
        }
        if sha256(&b[0..H_HEADER_SHA])[..] != b[H_HEADER_SHA..H_END] {
            return Err(EngramError::HeaderChecksum);
        }
        let version = rd_u32(b, 4);
        if version != FORMAT_VERSION {
            return Err(EngramError::BadVersion(version));
        }
        if b[H_END..HEADER_LEN].iter().any(|&x| x != 0) {
            return Err(EngramError::Corrupt("non-zero header padding".into()));
        }
        let us = |v: u32| usize::try_from(v).map_err(|_| EngramError::Overflow("u32 field"));
        let flags = rd_u32(b, 8);
        let hidden = us(rd_u32(b, 12))?;
        let rank = us(rd_u32(b, 20))?;
        let n_facts = us(rd_u32(b, 24))?;
        let n_entries = us(rd_u32(b, 28))?;
        let slots = us(rd_u32(b, 32))?;
        let n_vectors = us(rd_u32(b, 36))?;
        if flags & !FLAG_VECTORS != 0 {
            return Err(EngramError::Corrupt(format!("unknown flags {flags:#x}")));
        }
        let has_vec = flags & FLAG_VECTORS != 0;
        // AENG v1: rank is exactly 1 with residual vectors and exactly 0 (with hidden 0) without.
        if has_vec {
            if rank != 1 {
                return Err(EngramError::Corrupt(format!("AENG v1 requires rank 1 with vectors, got {rank}")));
            }
            if hidden == 0 || !hidden.is_multiple_of(ALIGN) {
                return Err(EngramError::Corrupt(format!("invalid residual width {hidden}")));
            }
        } else if rank != 0 || hidden != 0 || n_vectors != 0 {
            return Err(EngramError::Corrupt("rank/hidden/vectors set without the vector flag".into()));
        }
        let min_slots = n_entries.max(1).checked_mul(2).ok_or(EngramError::Overflow("index slots"))?;
        if !slots.is_power_of_two() || slots < min_slots {
            return Err(EngramError::Corrupt(format!("index slots {slots} invalid for {n_entries} entries")));
        }
        let index_len = slots.checked_mul(SLOT_LEN).ok_or(EngramError::Overflow("index length"))?;
        let facts_len = n_facts.checked_mul(FACT_LEN).ok_or(EngramError::Overflow("facts length"))?;
        let vec_len = if has_vec {
            let scales = align_up_checked(n_vectors.checked_mul(4).ok_or(EngramError::Overflow("scales"))?)?;
            let rows = n_vectors
                .checked_mul(rank)
                .and_then(|x| x.checked_mul(hidden))
                .ok_or(EngramError::Overflow("vector rows"))?;
            scales.checked_add(rows).ok_or(EngramError::Overflow("vector length"))?
        } else {
            0
        };
        let sec = |name: &'static str, off_at: usize, expect_len: Option<usize>| -> Result<(usize, usize), EngramError> {
            let off = usize::try_from(rd_u64(b, off_at)).map_err(|_| EngramError::OutOfBounds(name))?;
            let len = usize::try_from(rd_u64(b, off_at + 8)).map_err(|_| EngramError::OutOfBounds(name))?;
            if !off.is_multiple_of(ALIGN) {
                return Err(EngramError::Misaligned(name));
            }
            let end = off.checked_add(len).ok_or(EngramError::OutOfBounds(name))?;
            if off < HEADER_LEN || end > b.len() {
                return Err(EngramError::OutOfBounds(name));
            }
            if let Some(want) = expect_len {
                if len != want {
                    return Err(EngramError::Corrupt(format!("section {name} length {len} != {want}")));
                }
            }
            Ok((off, end))
        };
        let (off_index, end_index) = sec("index", 40, Some(index_len))?;
        let (off_facts, end_facts) = sec("facts", 56, Some(facts_len))?;
        let (off_arena, end_arena) = sec("arena", 72, None)?;
        let (off_vec, _) = sec("vectors", 88, Some(vec_len))?;
        if off_facts < end_index || off_arena < end_facts || off_vec < end_arena {
            return Err(EngramError::Corrupt("sections overlap or out of order".into()));
        }
        let len_arena = end_arena - off_arena;
        if sha256(&b[HEADER_LEN..])[..] != b[H_BODY_SHA..H_HEADER_SHA] {
            return Err(EngramError::BodyChecksum);
        }
        // Facts: arena ranges (checked), UTF-8, domain, vector index, reserved bits.
        for i in 0..n_facts {
            let o = off_facts + i * FACT_LEN; // < end_facts, proven by facts_len above
            for (so, sl, what) in [(rd_u32(b, o), rd_u32(b, o + 4), "text"), (rd_u32(b, o + 8), rd_u32(b, o + 12), "key")] {
                let (so, sl) = (us(so)?, us(sl)?);
                let end = so.checked_add(sl).ok_or(EngramError::Overflow("fact range"))?;
                if end > len_arena {
                    return Err(EngramError::Corrupt(format!("fact {i} {what} outside arena")));
                }
                std::str::from_utf8(&b[off_arena + so..off_arena + end])
                    .map_err(|_| EngramError::Corrupt(format!("fact {i} {what} not UTF-8")))?;
            }
            if Domain::from_u16(rd_u16(b, o + 16)).is_none() {
                return Err(EngramError::Corrupt(format!("fact {i} unknown domain")));
            }
            let v = rd_u32(b, o + 20);
            if v != NO_VEC && us(v)? >= n_vectors {
                return Err(EngramError::Corrupt(format!("fact {i} vector index {v} out of range")));
            }
            if rd_u64(b, o + 24) != 0 {
                return Err(EngramError::Corrupt(format!("fact {i} reserved bits set")));
            }
        }
        // Residual scales: finite and non-negative.
        for v in 0..n_vectors {
            let s = rd_f32(b, off_vec + v * 4);
            if !s.is_finite() || s < 0.0 {
                return Err(EngramError::Corrupt(format!("vector {v} scale {s} is not a finite non-negative number")));
            }
        }
        // Index: occupied count and fact references.
        let mut occupied = 0usize;
        for s in 0..slots {
            let o = off_index + s * SLOT_LEN;
            if rd_u64(b, o) != 0 {
                occupied += 1;
                if us(rd_u32(b, o + 8))? >= n_facts {
                    return Err(EngramError::Corrupt(format!("index slot {s} references missing fact")));
                }
            }
        }
        if occupied != n_entries {
            return Err(EngramError::Corrupt(format!("index has {occupied} entries, header says {n_entries}")));
        }
        let mut header_sha256 = [0u8; 32];
        header_sha256.copy_from_slice(&b[H_HEADER_SHA..H_END]);
        Ok(EngramStore {
            hidden: if has_vec { hidden } else { 0 },
            rank: if has_vec { rank } else { 0 },
            n_facts,
            n_entries,
            n_vectors,
            mask: slots - 1,
            off_index,
            off_facts,
            off_arena,
            off_vec,
            vec_scales_len: if has_vec { align_up_checked(n_vectors * 4)? } else { 0 },
            header_sha256,
            backing,
        })
    }

    pub fn info(&self) -> EngramInfo {
        EngramInfo {
            version: FORMAT_VERSION,
            n_facts: self.n_facts,
            n_entries: self.n_entries,
            index_slots: self.mask + 1,
            hidden: self.hidden,
            rank: self.rank,
            n_vectors: self.n_vectors,
            file_len: self.backing.bytes().len(),
            header_sha256: self.header_sha256.iter().map(|x| format!("{x:02x}")).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.n_facts
    }

    pub fn is_empty(&self) -> bool {
        self.n_facts == 0
    }

    fn arena_str(&self, off: u32, len: u32) -> &str {
        let b = self.backing.bytes();
        let s = self.off_arena + off as usize;
        // Validated at open; fall back to "" rather than panic if the invariant were ever broken.
        std::str::from_utf8(&b[s..s + len as usize]).unwrap_or("")
    }

    fn residual(&self, vec_idx: u32) -> Option<ResidualView<'_>> {
        if vec_idx == NO_VEC || self.rank == 0 {
            return None;
        }
        let b = self.backing.bytes();
        let v = vec_idx as usize;
        let scale = rd_f32(b, self.off_vec + v * 4);
        let start = self.off_vec + self.vec_scales_len + v * self.rank * self.hidden; // bounds proven at open
        let raw = &b[start..start + self.hidden];
        // i8 and u8 have identical size/alignment; reinterpret via safe per-byte cast-free view.
        let q: &[i8] = bytemuck_i8(raw);
        Some(ResidualView { scale, q })
    }

    /// Fact by index (key, domain, text, residual).
    pub fn fact(&self, i: u32) -> Option<Hit<'_>> {
        if i as usize >= self.n_facts {
            return None;
        }
        let b = self.backing.bytes();
        let o = self.off_facts + i as usize * FACT_LEN;
        Some(Hit {
            fact_index: i,
            score: 0,
            matched_keys: 0,
            key: self.arena_str(rd_u32(b, o + 8), rd_u32(b, o + 12)),
            domain: Domain::from_u16(rd_u16(b, o + 16)).unwrap_or(Domain::Other),
            text: self.arena_str(rd_u32(b, o), rd_u32(b, o + 4)),
            residual: self.residual(rd_u32(b, o + 20)),
        })
    }

    #[inline]
    fn probe(&self, h: u64, out: &mut Vec<(u32, u64, u16)>) {
        let b = self.backing.bytes();
        let mut pos = (h as usize) & self.mask;
        for _ in 0..=self.mask {
            let o = self.off_index + pos * SLOT_LEN;
            let k = rd_u64(b, o);
            if k == 0 {
                return;
            }
            if k == h {
                out.push((rd_u32(b, o + 8), h, rd_u16(b, o + 12)));
            }
            pos = (pos + 1) & self.mask;
        }
    }

    /// Deterministic lookup: deduplicated facts ranked by score desc, then fact index asc.
    pub fn lookup_prompt(&self, prompt: &str, max_hits: usize) -> Vec<Hit<'_>> {
        if max_hits == 0 || self.n_facts == 0 {
            return Vec::new();
        }
        let norm = normalize(prompt);
        let toks: Vec<&str> = norm.split(' ').filter(|t| !t.is_empty()).collect();
        let mut raw: Vec<(u32, u64, u16)> = Vec::with_capacity(32);
        // Exact phrases: every n-gram (1..=MAX_PHRASE_TOKENS) of the full token stream, hashed incrementally.
        for i in 0..toks.len() {
            let mut h = fnv_start(KeyKind::Phrase);
            for (n, t) in toks[i..].iter().take(MAX_PHRASE_TOKENS).enumerate() {
                if n > 0 {
                    h = fnv_feed(h, b" ");
                }
                h = fnv_feed(h, t.as_bytes());
                self.probe(fnv_finish(h), &mut raw);
            }
        }
        // Content-word bi-grams and tri-grams.
        let content: Vec<&str> = toks.iter().copied().filter(|t| !is_stopword(t)).collect();
        for w in content.windows(2) {
            self.probe(key_hash(KeyKind::Bigram, w), &mut raw);
        }
        for w in content.windows(3) {
            self.probe(key_hash(KeyKind::Trigram, w), &mut raw);
        }
        if raw.is_empty() {
            return Vec::new();
        }
        // Dedup (fact, key): a key repeated in the prompt counts once.
        raw.sort_unstable();
        raw.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        let mut agg: Vec<(u32, u32, u32)> = Vec::new(); // (fact, score, keys)
        for (f, _, w) in raw {
            match agg.last_mut() {
                Some(last) if last.0 == f => {
                    last.1 += w as u32;
                    last.2 += 1;
                }
                _ => agg.push((f, w as u32, 1)),
            }
        }
        agg.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        agg.truncate(max_hits);
        agg.into_iter()
            .filter_map(|(f, score, keys)| {
                self.fact(f).map(|mut h| {
                    h.score = score;
                    h.matched_keys = keys;
                    h
                })
            })
            .collect()
    }
}

/// `&[u8]` -> `&[i8]` without `unsafe` pointer tricks leaking into callers: one audited `unsafe` here.
fn bytemuck_i8(raw: &[u8]) -> &[i8] {
    // SAFETY: u8 and i8 have identical size (1) and alignment (1); every bit pattern is valid for both.
    unsafe { std::slice::from_raw_parts(raw.as_ptr() as *const i8, raw.len()) }
}

// ---------------------------------------------------------------------------------------------------------------
// Builder (write side)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct FactSpec {
    pub key: String,
    pub domain: Domain,
    pub text: String,
    /// Exact trigger phrases (normalized; 1..=MAX_PHRASE_TOKENS tokens each).
    pub phrases: Vec<String>,
    /// Optional residual direction (len == hidden); quantized to i8 + f32 scale.
    pub residual: Option<Vec<f32>>,
}

#[derive(serde::Deserialize)]
struct SeedFact {
    key: String,
    domain: String,
    text: String,
    #[serde(default)]
    phrases: Vec<String>,
}

/// Parse a JSONL seed corpus (`{"key","domain","text","phrases":[..]}` per line; `#` lines and blanks ignored).
pub fn load_seed_jsonl(text: &str) -> Result<Vec<FactSpec>, EngramError> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let s: SeedFact =
            serde_json::from_str(line).map_err(|e| EngramError::Build(format!("seed line {}: {e}", n + 1)))?;
        let domain =
            Domain::parse(&s.domain).ok_or_else(|| EngramError::Build(format!("seed line {}: domain {}", n + 1, s.domain)))?;
        out.push(FactSpec { key: s.key, domain, text: s.text, phrases: s.phrases, residual: None });
    }
    Ok(out)
}

pub struct EngramBuilder {
    hidden: u32,
    facts: Vec<FactSpec>,
}

impl Default for EngramBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl EngramBuilder {
    /// Text-only store (no residual section).
    pub fn new() -> Self {
        EngramBuilder { hidden: 0, facts: Vec::new() }
    }

    /// Store with a rank-1 residual slot of width `hidden` (2048 for Qwen3.6-35B-A3B).
    pub fn with_residuals(hidden: u32) -> Self {
        EngramBuilder { hidden, facts: Vec::new() }
    }

    pub fn add_fact(&mut self, f: FactSpec) -> Result<(), EngramError> {
        if f.key.trim().is_empty() || f.text.trim().is_empty() {
            return Err(EngramError::Build("empty key or text".into()));
        }
        if self.facts.iter().any(|g| g.key == f.key) {
            return Err(EngramError::Build(format!("duplicate key {}", f.key)));
        }
        for p in &f.phrases {
            let n = normalize(p).split(' ').filter(|t| !t.is_empty()).count();
            if n == 0 || n > MAX_PHRASE_TOKENS {
                return Err(EngramError::Build(format!("{}: phrase {p:?} has {n} tokens (1..={MAX_PHRASE_TOKENS})", f.key)));
            }
        }
        if let Some(r) = &f.residual {
            if self.hidden == 0 {
                return Err(EngramError::Build(format!("{}: residual given but builder has no residual slot", f.key)));
            }
            if r.len() != self.hidden as usize || r.iter().any(|v| !v.is_finite()) {
                return Err(EngramError::Build(format!("{}: residual must be {} finite floats", f.key, self.hidden)));
            }
        }
        self.facts.push(f);
        Ok(())
    }

    fn keys_for(f: &FactSpec) -> Vec<(u64, u16, KeyKind)> {
        let mut keys = Vec::new();
        let push_grams = |keys: &mut Vec<(u64, u16, KeyKind)>, content: &[&str], w2: u16, w3: u16| {
            for w in content.windows(2) {
                keys.push((key_hash(KeyKind::Bigram, w), w2, KeyKind::Bigram));
            }
            for w in content.windows(3) {
                keys.push((key_hash(KeyKind::Trigram, w), w3, KeyKind::Trigram));
            }
        };
        for p in &f.phrases {
            let norm = normalize(p);
            let toks: Vec<&str> = norm.split(' ').filter(|t| !t.is_empty()).collect();
            keys.push((key_hash(KeyKind::Phrase, &toks), phrase_weight(toks.len()), KeyKind::Phrase));
            let content: Vec<&str> = toks.iter().copied().filter(|t| !is_stopword(t)).collect();
            push_grams(&mut keys, &content, 2, 4);
        }
        let norm = normalize(&f.text);
        let content: Vec<&str> = norm.split(' ').filter(|t| !t.is_empty() && !is_stopword(t)).collect();
        push_grams(&mut keys, &content, 1, 2);
        // One entry per key per fact, keeping the strongest weight.
        keys.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        keys.dedup_by_key(|k| k.0);
        keys
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, EngramError> {
        let n_facts = self.facts.len();
        if n_facts == 0 {
            return Err(EngramError::Build("no facts".into()));
        }
        let has_vec = self.hidden > 0;
        // Arena + fact records + vectors.
        let mut arena: Vec<u8> = Vec::new();
        let mut facts = Vec::with_capacity(n_facts * FACT_LEN);
        let mut scales: Vec<f32> = Vec::new();
        let mut qdata: Vec<u8> = Vec::new();
        for f in &self.facts {
            let (to, tl) = (arena.len() as u32, f.text.len() as u32);
            arena.extend_from_slice(f.text.as_bytes());
            let (ko, kl) = (arena.len() as u32, f.key.len() as u32);
            arena.extend_from_slice(f.key.as_bytes());
            let vec_idx = match &f.residual {
                Some(r) => {
                    let max = r.iter().fold(0f32, |m, v| m.max(v.abs()));
                    let scale = if max > 0.0 { max / 127.0 } else { 0.0 };
                    scales.push(scale);
                    for v in r {
                        let q = if scale > 0.0 { (v / scale).round().clamp(-127.0, 127.0) as i8 } else { 0 };
                        qdata.push(q as u8);
                    }
                    (scales.len() - 1) as u32
                }
                None => NO_VEC,
            };
            facts.extend_from_slice(&to.to_le_bytes());
            facts.extend_from_slice(&tl.to_le_bytes());
            facts.extend_from_slice(&ko.to_le_bytes());
            facts.extend_from_slice(&kl.to_le_bytes());
            facts.extend_from_slice(&(f.domain as u16).to_le_bytes());
            facts.extend_from_slice(&0u16.to_le_bytes());
            facts.extend_from_slice(&vec_idx.to_le_bytes());
            facts.extend_from_slice(&0u64.to_le_bytes());
        }
        if arena.len() > u32::MAX as usize {
            return Err(EngramError::Build("arena exceeds 4 GiB".into()));
        }
        // Index.
        let mut entries: Vec<(u64, u32, u16, KeyKind)> = Vec::new();
        for (i, f) in self.facts.iter().enumerate() {
            for (h, w, k) in Self::keys_for(f) {
                entries.push((h, i as u32, w, k));
            }
        }
        let slots = (entries.len() * 2).max(16).next_power_of_two();
        let mask = slots - 1;
        let mut index = vec![0u8; slots * SLOT_LEN];
        for &(h, fact, w, kind) in &entries {
            let mut pos = (h as usize) & mask;
            loop {
                let o = pos * SLOT_LEN;
                if rd_u64(&index, o) == 0 {
                    index[o..o + 8].copy_from_slice(&h.to_le_bytes());
                    index[o + 8..o + 12].copy_from_slice(&fact.to_le_bytes());
                    index[o + 12..o + 14].copy_from_slice(&w.to_le_bytes());
                    index[o + 14] = kind as u8;
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        let n_vectors = scales.len();
        let mut vec_sec = Vec::new();
        if has_vec {
            for s in &scales {
                vec_sec.extend_from_slice(&s.to_le_bytes());
            }
            vec_sec.resize(align_up(n_vectors * 4), 0);
            vec_sec.extend_from_slice(&qdata);
        }
        // Layout.
        let off_index = HEADER_LEN;
        let off_facts = align_up(off_index + index.len());
        let off_arena = align_up(off_facts + facts.len());
        let off_vec = align_up(off_arena + arena.len());
        let total = off_vec + vec_sec.len();
        let mut out = vec![0u8; total];
        out[off_index..off_index + index.len()].copy_from_slice(&index);
        out[off_facts..off_facts + facts.len()].copy_from_slice(&facts);
        out[off_arena..off_arena + arena.len()].copy_from_slice(&arena);
        out[off_vec..off_vec + vec_sec.len()].copy_from_slice(&vec_sec);
        // Header.
        out[0..4].copy_from_slice(MAGIC);
        let put32 = |o: &mut Vec<u8>, at: usize, v: u32| o[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |o: &mut Vec<u8>, at: usize, v: u64| o[at..at + 8].copy_from_slice(&v.to_le_bytes());
        put32(&mut out, 4, FORMAT_VERSION);
        put32(&mut out, 8, if has_vec { FLAG_VECTORS } else { 0 });
        put32(&mut out, 12, self.hidden);
        put32(&mut out, 16, QWEN36_VOCAB);
        put32(&mut out, 20, if has_vec { 1 } else { 0 });
        put32(&mut out, 24, n_facts as u32);
        put32(&mut out, 28, entries.len() as u32);
        put32(&mut out, 32, slots as u32);
        put32(&mut out, 36, n_vectors as u32);
        for (at, off, len) in [
            (40, off_index, index.len()),
            (56, off_facts, facts.len()),
            (72, off_arena, arena.len()),
            (88, off_vec, vec_sec.len()),
        ] {
            put64(&mut out, at, off as u64);
            put64(&mut out, at + 8, len as u64);
        }
        let body = sha256(&out[HEADER_LEN..]);
        out[H_BODY_SHA..H_HEADER_SHA].copy_from_slice(&body);
        let head = sha256(&out[0..H_HEADER_SHA]);
        out[H_HEADER_SHA..H_END].copy_from_slice(&head);
        Ok(out)
    }

    /// Write atomically: an exclusive (`create_new`) temp file in the target directory named with the PID and a
    /// process-wide counter (retried on `AlreadyExists`), `sync_all`, then `rename` over the target. A reader
    /// never sees a torn file, concurrent builders never share a temp file, and the temp file is removed on error.
    /// Returns the SHA-256 of the written image (the value to pin with `open_with_expected_sha256`).
    pub fn write(&self, path: impl AsRef<Path>) -> Result<[u8; 32], EngramError> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = path.as_ref();
        let bytes = self.to_bytes()?;
        let digest = sha256(&bytes);
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => std::path::PathBuf::from("."),
        };
        let name = path.file_name().ok_or_else(|| EngramError::Build(format!("no file name in {}", path.display())))?;
        let (tmp, mut file) = {
            let mut attempt = 0u32;
            loop {
                let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tmp = dir.join(format!(".{}.tmp-{}-{n}", name.to_string_lossy(), std::process::id()));
                match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
                    Ok(f) => break (tmp, f),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 1000 => attempt += 1,
                    Err(e) => return Err(e.into()),
                }
            }
        };
        let result = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                drop(file);
                std::fs::rename(&tmp, path)
            });
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Ok(d) = std::fs::File::open(&dir) {
            let _ = d.sync_all(); // persist the rename (best effort; not supported on every filesystem)
        }
        Ok(digest)
    }
}
