// Copyright (c) 2024-2026 Mikko Tanner. All rights reserved.
// License: MIT OR Apache-2.0

/*!
Hashing with xxh3, with drop-in replacements for std's hashing types:

| std                                       | this crate                                        |
|-------------------------------------------|---------------------------------------------------|
| [DefaultHasher](std::hash::DefaultHasher) | [QuickXxh3Hasher], or [CustomXxh3Hasher] for its extras |
| [RandomState]                             | [RandomXxh3Builder]                               |
| `BuildHasherDefault<DefaultHasher>`       | [QuickXxh3Builder]                                |
| [HashMap], [HashSet]                      | [Xxh3HashMap], [Xxh3HashSet]; randomized: [RandomXxh3HashMap], [RandomXxh3HashSet] |

Create the maps and sets with `::default()`, as `::new()` exists for std's
[RandomState] only. See [CustomXxh3Hasher] on what stable output covers.
*/

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState},
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
};
use xxhash_rust::{
    const_xxh3::const_custom_default_secret,
    xxh3::{xxh3_64, xxh3_64_with_secret, xxh3_64_with_seed, Xxh3, Xxh3Builder},
};

#[cfg(feature = "size_of")]
use size_of::{Context, SizeOf};

const XXH3_SECRET_SIZE: usize = 192;
const XXH3_SECRET_SEED: u64 = 0xDEAD_BEEF_FEED_F00D;
const XXH3_SECRET: [u8; XXH3_SECRET_SIZE] = const_custom_default_secret(XXH3_SECRET_SEED);
/**
Input size up to which [QuickXxh3Hasher] hashes in one go: the most xxh3
hashes in a single pass, as it processes longer inputs in stripes. The
buffer is left uninitialized, so its size costs nothing up front.
*/
const QUICK_BUF_SIZE: usize = 240;
/// Input size up to which [QuickXxh3Hasher] keeps the input in registers.
const QUICK_SMALL_SIZE: usize = 32;
/// Xxh3's own default secret, used with a seed.
const XXH3_DEFAULT_SECRET: [u8; XXH3_SECRET_SIZE] = const_custom_default_secret(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Xxh3Error {
    /// The secret is not 192 bytes long; holds its actual length.
    InvalidSecretSize(usize),
}

impl Display for Xxh3Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretSize(len) => write!(
                f,
                "invalid secret size: {len} bytes, expected {XXH3_SECRET_SIZE}"
            ),
        }
    }
}

impl Error for Xxh3Error {}

/**
Build a new [Xxh3] hasher with a given seed and Xxh3 default secret.

By [Xxh3::with_seed], which derives the secret for long inputs from the
seed in each xxhash-rust release checked (0.8.15, 0.8.19, 0.8.21). The
hasher of `Xxh3Builder::with_seed()` ignored the seed past 240 bytes in
0.8.15.
*/
#[inline]
fn build_xxh3_with_seed(seed: u64) -> Xxh3 {
    Xxh3::with_seed(seed)
}

/// Build a new [Xxh3] hasher with a given secret (`seed = 0` in this case).
/// Secret size must be exactly [XXH3_SECRET_SIZE] bytes (192).
#[inline]
fn build_xxh3_with_secret(secret: [u8; XXH3_SECRET_SIZE]) -> Xxh3 {
    Xxh3Builder::new().with_secret(secret).build()
}

/**
Build a new [Xxh3] hasher with a given seed and secret.
Secret size must be exactly [XXH3_SECRET_SIZE] bytes (192).

The seed is applied to the secret ([seeded_secret]) instead of being handed
to [Xxh3]: given both, [Xxh3] hashes inputs of up to 240 bytes with its own
default secret, and longer ones without the seed.
*/
fn build_xxh3_with_secret_and_seed(secret: [u8; XXH3_SECRET_SIZE], seed: u64) -> Xxh3 {
    build_xxh3_with_secret(seeded_secret(&secret, seed))
}

/**
Apply `seed` to `secret` the way xxh3 derives a secret from a seed: add it
to the first and subtract it from the second `u64` of each 16-byte block.
A seed of 0 leaves the secret as is.
*/
fn seeded_secret(secret: &[u8; XXH3_SECRET_SIZE], seed: u64) -> [u8; XXH3_SECRET_SIZE] {
    let mut derived: [u8; XXH3_SECRET_SIZE] = *secret;
    let (words, _) = derived.as_chunks_mut::<8>();
    for (i, word) in words.iter_mut().enumerate() {
        let value: u64 = u64::from_le_bytes(*word);
        let value: u64 = match i % 2 {
            0 => value.wrapping_add(seed),
            _ => value.wrapping_sub(seed),
        };
        *word = value.to_le_bytes();
    }
    derived
}

/// Build a new [Xxh3] hasher with our custom secret (`XXH3_SECRET`).
#[inline]
pub fn build_xxh3_with_custom_secret() -> Xxh3 {
    Xxh3Builder::new().with_secret(XXH3_SECRET).build()
}

/* --------------------------------- */

/**
A custom [Xxh3] hasher with a configurable seed and secret. The default
is seed 0 with our custom secret, itself derived from a non-zero seed.

This hasher can be used as a drop-in replacement for the standard
[std::hash::DefaultHasher], with these notable differences:
- it uses the `xxHash3` algorithm instead of `SipHash` (obviously)
- its state can be reset without having to recreate the full hasher
- it can be used as a [BuildHasher] for [HashMap] and friends
- the hash output is stable by default (no randomization)
- `xxHash3` is extremely fast for hashing large amounts of data

For hashing values one at a time, e.g. a `HashMap` key or a digest per
item, [QuickXxh3Hasher] is the better replacement, with the same hashes:
setting this one up takes ~15 ns, three times what `DefaultHasher` needs to
hash a small item, and it is 832 bytes large. This one is for resetting and
reseeding, custom secrets, and streaming long inputs.

Stable output means that the same bytes always hash the same, on any
platform. Values hashed through their [Hash] impls depend on the bytes
those feed the hasher, which differ between platforms (endianness, `usize`
width) and may change between Rust versions. For a hash that must not
change, e.g. one that is stored, hash the bytes with [hash_bytes] or
[Hasher::write].
*/
#[derive(Clone)]
pub struct CustomXxh3Hasher {
    xxh: Xxh3,
    seed: u64,
    secret: Xxh3Secret,
}

/// The secret a [CustomXxh3Hasher] is built with, kept for [CustomXxh3Hasher::change_seed].
#[derive(Clone)]
enum Xxh3Secret {
    /// Xxh3's own default secret, with any seed applied by [Xxh3] itself.
    Xxh3Default,
    /// [XXH3_SECRET], referred to rather than copied into every hasher.
    Crate,
    Custom([u8; XXH3_SECRET_SIZE]),
}

impl CustomXxh3Hasher {
    /// Create a new [CustomXxh3Hasher] with the default seed (0) and our custom secret.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /**
    Create a new [CustomXxh3Hasher] hashing as standard xxh3 with `seed`, so
    with Xxh3's default secret rather than our custom one. `with_seed(0)` thus
    equals [CustomXxh3Hasher::new_xxh3_defaults], not [CustomXxh3Hasher::new].
    */
    pub fn with_seed(seed: u64) -> Self {
        Self {
            xxh: build_xxh3_with_seed(seed),
            seed,
            secret: Xxh3Secret::Xxh3Default,
        }
    }

    /// Create a new [CustomXxh3Hasher] with Xxh3 defaults.
    pub fn new_xxh3_defaults() -> Self {
        Self {
            xxh: Xxh3Builder::new().build(),
            seed: 0,
            secret: Xxh3Secret::Xxh3Default,
        }
    }

    /// Build a Xxh3 hasher with a custom secret
    pub fn with_secret(secret: &[u8]) -> Result<Self, Xxh3Error> {
        let secret: [u8; XXH3_SECRET_SIZE] = validate_secret_size(secret)?;
        Ok(Self {
            xxh: build_xxh3_with_secret(secret),
            seed: 0,
            secret: Xxh3Secret::Custom(secret),
        })
    }

    /**
    Build a Xxh3 hasher with a custom secret and seed. Both of them affect
    the hash of every input, short or long, with one exception: the seed
    `1 << 63` leaves inputs of 0 and of 4 to 16 bytes hashing as with seed 0.
    Xxh3 reads the secret there as the xor of two adjacent words, which the
    seed is added to and subtracted from, and for this one seed both only
    flip the top bit.
    */
    pub fn with_secret_and_seed(secret: &[u8], seed: u64) -> Result<Self, Xxh3Error> {
        let secret: [u8; XXH3_SECRET_SIZE] = validate_secret_size(secret)?;
        Ok(Self {
            xxh: build_xxh3_with_secret_and_seed(secret, seed),
            seed,
            secret: Xxh3Secret::Custom(secret),
        })
    }

    /// Get the seed value used by this hasher.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Get the secret value used by this hasher, if it's not Xxh3's default.
    fn secret(&self) -> Option<&[u8; XXH3_SECRET_SIZE]> {
        match &self.secret {
            Xxh3Secret::Xxh3Default => None,
            Xxh3Secret::Crate => Some(&XXH3_SECRET),
            Xxh3Secret::Custom(secret) => Some(secret),
        }
    }

    /// Return the current hash digest and reset the hasher to its initial state.
    #[inline]
    pub fn reset(&mut self) -> u64 {
        let state: u64 = self.finish();
        self.xxh.reset();
        state
    }

    /**
    Change the seed value used by this hasher. With a secret other than
    Xxh3's default, the seed goes in as in [CustomXxh3Hasher::with_secret_and_seed],
    with the exception named there.

    NOTE: all current state **will** be lost.
    */
    pub fn change_seed(&mut self, seed: u64) {
        if self.secret().is_some() {
            *self = Self::with_secret_and_seed(self.secret().unwrap(), seed).unwrap();
        } else {
            *self = Self::with_seed(seed);
        }
    }

    /// Combine this hash with another hash value
    pub fn combine(&mut self, other: u64) {
        self.write_u64(other);
    }

    /**
    Hash multiple items efficiently, continuing from the current state, and
    return the digest. The items go in with [Hash::hash_slice], which feeds
    e.g. a slice of integers to the hasher as one write of all its bytes.
    */
    pub fn hash_batch<T: Hash>(&mut self, items: &[T]) -> u64 {
        T::hash_slice(items, self);
        self.finish()
    }
}

/* --------------------------------- */

impl Default for CustomXxh3Hasher {
    /// A [CustomXxh3Hasher] with the default seed (0) and our custom secret (`XXH3_SECRET`).
    fn default() -> Self {
        Self {
            xxh: build_xxh3_with_secret(XXH3_SECRET),
            seed: 0,
            secret: Xxh3Secret::Crate,
        }
    }
}

impl Hasher for CustomXxh3Hasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.xxh.write(bytes);
    }

    /**
    Returns the hash value for the values written so far.

    Despite the name, the method does not reset the hasher’s internal state.
    Additional `write()`s will continue from the current value. If you need
    to start a fresh hash value, you will have to `reset()` the hasher.
    */
    #[inline]
    fn finish(&self) -> u64 {
        self.xxh.finish()
    }
}

impl BuildHasher for CustomXxh3Hasher {
    type Hasher = CustomXxh3Hasher;

    /// Build a fresh [CustomXxh3Hasher] with this one's seed and secret.
    fn build_hasher(&self) -> Self::Hasher {
        let mut hasher: CustomXxh3Hasher = self.clone();
        hasher.xxh.reset();
        hasher
    }
}

/* --------------------------------- */

impl Deref for CustomXxh3Hasher {
    type Target = Xxh3;

    fn deref(&self) -> &Self::Target {
        &self.xxh
    }
}

impl DerefMut for CustomXxh3Hasher {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.xxh
    }
}

/* --------------------------------- */

impl Debug for CustomXxh3Hasher {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CustomXxh3Hasher(hash: {}, seed: {}, custom secret: {})",
            self.finish(),
            self.seed,
            self.secret().is_some()
        )
    }
}

#[cfg(feature = "size_of")]
impl SizeOf for CustomXxh3Hasher {
    /// Nothing to add: all of the hasher's state is inline, none on the heap.
    fn size_of_children(&self, _context: &mut Context) {}
}

/* --------------------------------- */

/**
The drop-in replacement for std's [DefaultHasher](std::hash::DefaultHasher),
for hashing one item at a time, e.g. a `HashMap` key or a digest per element
of a collection. Setting up a streaming [Xxh3] (as in [CustomXxh3Hasher])
costs far more than hashing a few bytes, so this hasher collects the input
and hashes it in one go: ~1 ns for a `u64`, where setting up a
[CustomXxh3Hasher] takes ~15 ns. Up to 32 bytes, e.g. a short string or a
few integer fields, it collects them in registers, and up to 240 in a
buffer, hashed with [hash_bytes]. Longer inputs, which xxh3 can't hash in
one pass anyway, spill over into a [CustomXxh3Hasher].

For the same input, the hash is identical to that of the default
[CustomXxh3Hasher], as the one-shot and streaming forms of xxh3 agree.
With `SEEDED`, made by [QuickXxh3Hasher::with_seed], it is identical to
that of [CustomXxh3Hasher::with_seed] with the same seed. The mode is a type parameter
so that the unused one costs nothing, not even a branch.
*/
#[derive(Clone)]
pub struct QuickXxh3Hasher<const SEEDED: bool = false> {
    /**
    The input so far, little-endian, while it is at most 32 bytes long:
    bytes 0-15 in `small`, 16-31 in `small_hi`. It is hashed from these
    registers as is: hashing it from `buf` right after writing it there makes
    the CPU wait for the writes to land in memory, as xxh3's reads straddle
    them (store-to-load forwarding fails).
    */
    small: u128,
    small_hi: u128,
    /// The input so far once longer than 32 bytes, when `buf[..len]` is initialized.
    buf: [MaybeUninit<u8>; QUICK_BUF_SIZE],
    len: usize,
    /// Only used with `SEEDED`.
    seed: u64,
    /// Set once the input no longer fits in `buf`.
    spill: Option<Box<CustomXxh3Hasher>>,
}

impl QuickXxh3Hasher {
    /// Create a new [QuickXxh3Hasher] hashing as the default [CustomXxh3Hasher].
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }
}

impl QuickXxh3Hasher<true> {
    /// Create a new [QuickXxh3Hasher] hashing as [CustomXxh3Hasher::with_seed] with `seed`.
    #[inline]
    pub fn with_seed(seed: u64) -> Self {
        Self::build(seed)
    }
}

impl<const SEEDED: bool> QuickXxh3Hasher<SEEDED> {
    /**
    Built field by field so that `buf` stays uninitialized. From a struct
    literal, whose fields are all constants, the compiler writes the whole
    value with one memset, zeroing `buf` as well.
    */
    #[inline]
    fn build(seed: u64) -> Self {
        let mut hasher: MaybeUninit<Self> = MaybeUninit::uninit();
        let ptr: *mut Self = hasher.as_mut_ptr();
        // SAFETY: every field but buf is written, and buf may be uninitialized
        unsafe {
            (&raw mut (*ptr).small).write(0);
            (&raw mut (*ptr).small_hi).write(0);
            (&raw mut (*ptr).len).write(0);
            (&raw mut (*ptr).seed).write(seed);
            (&raw mut (*ptr).spill).write(None);
            hasher.assume_init()
        }
    }

    /// The input written so far, once longer than 32 bytes and as long as it fits in `buf`.
    #[inline]
    fn buffered(&self) -> &[u8] {
        // SAFETY: write() initializes buf[..len] before extending len over it
        unsafe { self.buf[..self.len].assume_init_ref() }
    }

    /// The bytes in `small` and `small_hi`, of which the first `len` are the input.
    #[inline]
    fn small_bytes(&self) -> [u8; QUICK_SMALL_SIZE] {
        let mut bytes: [u8; QUICK_SMALL_SIZE] = [0; QUICK_SMALL_SIZE];
        bytes[..16].copy_from_slice(&self.small.to_le_bytes());
        bytes[16..].copy_from_slice(&self.small_hi.to_le_bytes());
        bytes
    }

    /// Move the input so far from `small` and `small_hi` over to `buf`, as it grows past 32 bytes.
    #[inline]
    fn small_to_buf(&mut self) {
        let bytes: [u8; QUICK_SMALL_SIZE] = self.small_bytes();
        self.buf[..QUICK_SMALL_SIZE].write_copy_of_slice(&bytes);
    }

    /// Write `bytes` as the input grows past 16 bytes: to `small_hi` up to 32, then on to `buf`.
    #[inline]
    fn write_long(&mut self, bytes: &[u8]) {
        // nothing to add, and at 32 bytes the place to shift to is past the registers
        if bytes.is_empty() {
            return;
        }
        let end: usize = self.len + bytes.len();
        if let Some(hasher) = &mut self.spill {
            hasher.write(bytes);
        } else if end <= QUICK_SMALL_SIZE {
            let (lo, hi): (u128, u128) = read_small32(bytes);
            let (lo, hi): (u128, u128) = shl256(lo, hi, self.len * 8);
            self.small |= lo;
            self.small_hi |= hi;
            self.len = end;
        } else if end <= QUICK_BUF_SIZE {
            if self.len > 0 && self.len <= QUICK_SMALL_SIZE {
                self.small_to_buf();
            }
            self.buf[self.len..end].write_copy_of_slice(bytes);
            self.len = end;
        } else {
            self.spill(bytes);
        }
    }

    /**
    Append an integer of `size` bytes, given as `value` with its bytes in
    input order from the low end, straight into the registers while it fits
    in them. Through `write()` an integer that ends past 16 bytes goes by
    way of `write_long()`, out of line, and the hash of a few integer fields
    no longer folds.
    */
    #[inline(always)]
    fn write_int(&mut self, value: u128, size: usize) {
        let end: usize = self.len + size;
        if end <= QUICK_SMALL_SIZE && self.spill.is_none() {
            let (lo, hi): (u128, u128) = shl256(value, 0, self.len * 8);
            self.small |= lo;
            self.small_hi |= hi;
            self.len = end;
        } else {
            self.write_long(&value.to_le_bytes()[..size]);
        }
    }

    /// Move the input so far over to a streaming hasher, and continue there.
    #[cold]
    fn spill(&mut self, bytes: &[u8]) {
        let mut hasher: Box<CustomXxh3Hasher> = Box::new(match SEEDED {
            true => CustomXxh3Hasher::with_seed(self.seed),
            false => CustomXxh3Hasher::default(),
        });
        match self.len <= QUICK_SMALL_SIZE {
            true => hasher.write(&self.small_bytes()[..self.len]),
            false => hasher.write(self.buffered()),
        }
        hasher.write(bytes);
        self.spill = Some(hasher);
    }
}

impl Default for QuickXxh3Hasher {
    /// A [QuickXxh3Hasher] hashing as the default [CustomXxh3Hasher].
    #[inline]
    fn default() -> Self {
        Self::build(0)
    }
}

impl<const SEEDED: bool> Hasher for QuickXxh3Hasher<SEEDED> {
    /**
    Always inlined, as is `finish()`, for the input to stay in registers,
    but only for up to 16 bytes, the rest being in `write_long()`: more
    inlined code slows down the shorter inputs (see the README's notes on
    hashing short inputs).
    */
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let end: usize = self.len + bytes.len();
        if end <= 16 && self.spill.is_none() {
            // bytes are only empty if len may be 16, too far to shift by
            if !bytes.is_empty() {
                self.small |= read_small(bytes) << (self.len * 8);
            }
            self.len = end;
        } else {
            self.write_long(bytes);
        }
    }

    /// A single byte, e.g. the 0xff that ends a str, is quick to append in the registers,
    /// sparing a str of 16-31 bytes a call to `write_long()`.
    #[inline]
    fn write_u8(&mut self, i: u8) {
        if self.len < QUICK_SMALL_SIZE && self.spill.is_none() {
            match self.len < 16 {
                true => self.small |= (i as u128) << (self.len * 8),
                false => self.small_hi |= (i as u128) << ((self.len - 16) * 8),
            }
            self.len += 1;
        } else {
            self.write(&[i]);
        }
    }

    /// The integers go into the registers as they are; see `write_int()`.
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.write_int(i.to_le() as u128, size_of::<u16>());
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_int(i.to_le() as u128, size_of::<u32>());
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.write_int(i.to_le() as u128, size_of::<u64>());
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.write_int(i.to_le(), size_of::<u128>());
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_int(i.to_le() as u128, size_of::<usize>());
    }

    /**
    Always inlined: for input of a fixed size, e.g. a `u64`, the hash then
    folds down to a few instructions with no buffer at all. LLVM's inliner
    doesn't foresee that, and often keeps it out of line otherwise.
    */
    #[inline(always)]
    fn finish(&self) -> u64 {
        match &self.spill {
            Some(hasher) => hasher.finish(),
            None if self.len <= QUICK_SMALL_SIZE => {
                let (small, small_hi, len): (u128, u128, usize) =
                    (self.small, self.small_hi, self.len);
                match SEEDED {
                    true => xxh3_small(small, small_hi, len, self.seed, &XXH3_DEFAULT_SECRET),
                    false => xxh3_small(small, small_hi, len, 0, &XXH3_SECRET),
                }
            }
            None if SEEDED => xxh3_64_with_seed(self.buffered(), self.seed),
            None => hash_bytes(self.buffered()),
        }
    }
}

impl<const SEEDED: bool> Debug for QuickXxh3Hasher<SEEDED> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "QuickXxh3Hasher(hash: {})", self.finish())
    }
}

#[cfg(feature = "size_of")]
impl<const SEEDED: bool> SizeOf for QuickXxh3Hasher<SEEDED> {
    fn size_of_children(&self, context: &mut Context) {
        if self.spill.is_some() {
            context
                .add(size_of::<CustomXxh3Hasher>())
                .add_distinct_allocation();
        }
    }
}

/* ----- xxh3 of short input, from a register ----- */

/// The little-endian `u64` at `at` in `bytes`.
#[inline(always)]
fn le_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// The little-endian `u128` at `at` in `bytes`.
#[inline(always)]
fn le_u128(bytes: &[u8], at: usize) -> u128 {
    u128::from_le_bytes(bytes[at..at + 16].try_into().unwrap())
}

/// The little-endian `u32` at `at` in `bytes`, as a `u64`.
#[inline(always)]
fn le_u32(bytes: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as u64
}

/// Read `bytes`, at most 16 of them, into a little-endian `u128`.
#[inline(always)]
fn read_small(bytes: &[u8]) -> u128 {
    let n: usize = bytes.len();
    if n >= 8 {
        le_u64(bytes, 0) as u128 | (le_u64(bytes, n - 8) as u128) << ((n - 8) * 8)
    } else if n >= 4 {
        le_u32(bytes, 0) as u128 | (le_u32(bytes, n - 4) as u128) << ((n - 4) * 8)
    } else if n > 0 {
        bytes[0] as u128
            | (bytes[n / 2] as u128) << (n / 2 * 8)
            | (bytes[n - 1] as u128) << ((n - 1) * 8)
    } else {
        0
    }
}

/// Read `bytes`, at most 32 of them, into little-endian `u128`s of bytes 0-15 and 16-31.
#[inline(always)]
fn read_small32(bytes: &[u8]) -> (u128, u128) {
    match bytes.len() {
        0..=16 => (read_small(bytes), 0),
        _ => (le_u128(bytes, 0), read_small(&bytes[16..])),
    }
}

/// Shift the 256-bit `(lo, hi)` left by `shift` bits, less than 256, with `hi` 0 for 128 or more.
#[inline(always)]
fn shl256(lo: u128, hi: u128, shift: usize) -> (u128, u128) {
    match shift {
        0 => (lo, hi),
        1..128 => (lo << shift, hi << shift | lo >> (128 - shift)),
        _ => (0, lo << (shift - 128)),
    }
}

/**
xxh3 of the `len` bytes (at most 32) in `small` and `small_hi`, computed as
xxhash-rust's `xxh3_64_0to16()` and `xxh3_64_7to128()` do from a slice.
`seed` and `secret` are as there: 0 with a custom secret, or a seed with
Xxh3's default secret.
*/
#[inline(always)]
fn xxh3_small(
    small: u128,
    small_hi: u128,
    len: usize,
    seed: u64,
    secret: &[u8; XXH3_SECRET_SIZE],
) -> u64 {
    let input32 = |at: usize| -> u64 { (small >> (at * 8)) as u32 as u64 };
    let input64 = |at: usize| -> u64 { (small >> (at * 8)) as u64 };
    let secret32 = |at: usize| -> u64 { le_u32(secret, at) };
    let secret64 = |at: usize| -> u64 { le_u64(secret, at) };
    if len > 16 {
        // the first and the last 16 bytes, mixed with the first 32 of the secret
        let last: u128 = match (len - 16) * 8 {
            128 => small_hi,
            shift => small >> shift | small_hi << (128 - shift),
        };
        let mix16 = |input: u128, at: usize| -> u64 {
            let lo: u64 = input as u64 ^ secret64(at).wrapping_add(seed);
            let hi: u64 = (input >> 64) as u64 ^ secret64(at + 8).wrapping_sub(seed);
            mul128_fold64(lo, hi)
        };
        let acc: u64 = (len as u64)
            .wrapping_mul(0x9E37_79B1_85EB_CA87)
            .wrapping_add(mix16(small, 0))
            .wrapping_add(mix16(last, 16));
        xxh3_avalanche(acc)
    } else if len > 8 {
        let lo: u64 = input64(0) ^ (secret64(24) ^ secret64(32)).wrapping_add(seed);
        let hi: u64 = input64(len - 8) ^ (secret64(40) ^ secret64(48)).wrapping_sub(seed);
        let acc: u64 = (len as u64)
            .wrapping_add(lo.swap_bytes())
            .wrapping_add(hi)
            .wrapping_add(mul128_fold64(lo, hi));
        xxh3_avalanche(acc)
    } else if len >= 4 {
        let seed: u64 = seed ^ ((seed as u32).swap_bytes() as u64) << 32;
        let input: u64 = input32(len - 4).wrapping_add(input32(0) << 32);
        let keyed: u64 = input ^ (secret64(8) ^ secret64(16)).wrapping_sub(seed);
        xxh3_strong_avalanche(keyed, len as u64)
    } else if len > 0 {
        let byte = |at: usize| -> u64 { (small >> (at * 8)) as u8 as u64 };
        let combo: u64 = byte(0) << 16 | byte(len >> 1) << 24 | byte(len - 1) | (len as u64) << 8;
        xxh64_avalanche(combo ^ (secret32(0) ^ secret32(4)).wrapping_add(seed))
    } else {
        xxh64_avalanche(seed ^ secret64(56) ^ secret64(64))
    }
}

/// The 128-bit product of `lo` and `hi`, its halves xor'ed together.
#[inline(always)]
fn mul128_fold64(lo: u64, hi: u64) -> u64 {
    let product: u128 = lo as u128 * hi as u128;
    product as u64 ^ (product >> 64) as u64
}

#[inline(always)]
fn xxh3_avalanche(mut value: u64) -> u64 {
    value ^= value >> 37;
    value = value.wrapping_mul(0x1656_6791_9E37_79F9);
    value ^ value >> 32
}

#[inline(always)]
fn xxh3_strong_avalanche(mut value: u64, len: u64) -> u64 {
    value ^= value.rotate_left(49) ^ value.rotate_left(24);
    value = value.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    value ^= (value >> 35).wrapping_add(len);
    value = value.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    value ^ value >> 28
}

#[inline(always)]
fn xxh64_avalanche(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    value ^= value >> 29;
    value = value.wrapping_mul(0x1656_67B1_9E37_79F9);
    value ^ value >> 32
}

/**
A [BuildHasher] for `HashMap` and friends, building a [QuickXxh3Hasher]
per operation. The hashes are stable, the same as those of the default
[CustomXxh3Hasher]; for randomized ones, see [RandomXxh3Builder].
*/
pub type QuickXxh3Builder = BuildHasherDefault<QuickXxh3Hasher>;

/* --------------------------------- */

/**
A trait for types which can hash themselves using the [Xxh3] algorithm.

A recommended way to implement this trait is to use the [CustomXxh3Hasher]
(or for short inputs, the faster [QuickXxh3Hasher]) internally for more
complex types, and [hash_bytes] for simple types which can be represented
as byte slices.
*/
pub trait Xxh3Hashable {
    /// Calculates the xxHash3 value for this item using the provided hasher.
    fn xxh3<H: Hasher>(&self, state: &mut H);
    /// Calculates the xxHash3 value for this item in whichever way
    /// the item / implementation chooses to.
    fn xxh3_digest(&self) -> u64;
}

/**
A wrapper struct for hashing a value that implements [Xxh3Hashable] using
the standard [Hash] trait, e.g. as a `HashMap` key: hashing the wrapper
feeds the value to the hasher with [Xxh3Hashable::xxh3]. As with [Hash],
values equal by [Eq] must feed the hasher the same input.

Example:
```
use custom_xxh3::{QuickXxh3Hasher, Xxh3Hashable, Xxh3Wrapper};
use std::collections::HashMap;
use std::hash::Hasher;

#[derive(PartialEq, Eq)]
struct Point {
    x: u32,
    y: u32,
}

impl Xxh3Hashable for Point {
    fn xxh3<H: Hasher>(&self, state: &mut H) {
        state.write_u32(self.x);
        state.write_u32(self.y);
    }

    fn xxh3_digest(&self) -> u64 {
        let mut hasher = QuickXxh3Hasher::default();
        self.xxh3(&mut hasher);
        hasher.finish()
    }
}

let mut map = HashMap::new();
map.insert(Xxh3Wrapper(Point { x: 1, y: 2 }), "a");
assert_eq!(map[&Xxh3Wrapper(Point { x: 1, y: 2 })], "a");
```
*/
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xxh3Wrapper<T>(pub T);

impl<T: Xxh3Hashable> Hash for Xxh3Wrapper<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.xxh3(state);
    }
}

/* --------------------------------- */

/**
Randomized hashing, like std's [RandomState]: each builder draws a random
seed once, and builds [QuickXxh3Hasher]s hashing as
[CustomXxh3Hasher::with_seed] with that seed. Unlike SipHash, though, xxh3 is not designed to resist
collisions crafted by an attacker (HashDoS), seeded or not.
*/
#[derive(Clone)]
pub struct RandomXxh3Builder {
    seed: u64,
}

impl RandomXxh3Builder {
    pub fn new() -> Self {
        // Use a RandomState to generate a seed
        let seed: u64 = {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write(&[0; 64]); // Some input to hash
            hasher.finish()
        };
        Self { seed }
    }

    #[inline]
    pub fn build_hasher(&self) -> QuickXxh3Hasher<true> {
        QuickXxh3Hasher::with_seed(self.seed)
    }
}

impl Debug for RandomXxh3Builder {
    /// Leaves the seed out, as [RandomState] does with its keys.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RandomXxh3Builder").finish_non_exhaustive()
    }
}

impl Default for RandomXxh3Builder {
    fn default() -> Self {
        Self::new()
    }
}

// Allow using this as a BuildHasher for HashMap
impl BuildHasher for RandomXxh3Builder {
    type Hasher = QuickXxh3Hasher<true>;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        self.build_hasher()
    }
}

/* --------------------------------- */

/**
A [HashMap] with stable hashes, by [QuickXxh3Builder], to swap in for std's.
As `HashMap::new()` exists for std's [RandomState] only, create it with
`Xxh3HashMap::default()`, or `with_capacity_and_hasher(n, Default::default())`.
*/
pub type Xxh3HashMap<K, V> = HashMap<K, V, QuickXxh3Builder>;
/// A [HashSet] with stable hashes, by [QuickXxh3Builder]; see [Xxh3HashMap].
pub type Xxh3HashSet<T> = HashSet<T, QuickXxh3Builder>;
/// A [HashMap] with hashes randomized per map, by [RandomXxh3Builder]; see [Xxh3HashMap].
pub type RandomXxh3HashMap<K, V> = HashMap<K, V, RandomXxh3Builder>;
/// A [HashSet] with hashes randomized per set, by [RandomXxh3Builder]; see [Xxh3HashMap].
pub type RandomXxh3HashSet<T> = HashSet<T, RandomXxh3Builder>;

/* --------------------------------- */

pub trait Xxh3OptimizedHash {
    /// Provide specialized hashing for specific types
    fn hash_optimized<H: Hasher>(&self, state: &mut H);
}

impl CustomXxh3Hasher {
    /// Fast path for types with optimized implementation
    #[inline]
    pub fn hash_optimized<T: Xxh3OptimizedHash>(&mut self, value: &T) {
        value.hash_optimized(self)
    }
}

/* ########################## UTILITY FUNCTIONS ############################ */

/// Hash a byte slice using [Xxh3] "oneshot" `xxh3_64_with_secret()` and our
/// custom secret, generated from the constant seed `0xDEAD_BEEF_FEED_F00D`.
#[inline]
pub fn hash_bytes(bytes: &[u8]) -> u64 {
    xxh3_64_with_secret(bytes, &XXH3_SECRET)
}

/// Hash a byte slice using [Xxh3] "oneshot" `xxh3_64()` and Xxh3 default seed.
#[inline]
pub fn hash_bytes_default(bytes: &[u8]) -> u64 {
    xxh3_64(bytes)
}

/**
A function to hash an item using [Xxh3] as the hasher. The item in
question must implement the [Hash] trait, obviously.

The result is the same as with a default [CustomXxh3Hasher], but as this
uses a [QuickXxh3Hasher], short items (up to 240 bytes of input) are
hashed without setting up a streaming `Xxh3` for each call.
If the item can be represented as a byte slice, [hash_bytes] is still the
most direct way. Note that the hash depends on the item's [Hash] impl; see
[CustomXxh3Hasher] on what stable output covers.
*/
#[inline]
pub fn hash_item<T>(item: &T) -> u64
where
    T: Hash,
{
    let mut hasher: QuickXxh3Hasher = QuickXxh3Hasher::default();
    item.hash(&mut hasher);
    hasher.finish()
}

/// Validate the secret size for [CustomXxh3Hasher], returning the secret as an array.
#[inline]
fn validate_secret_size(secret: &[u8]) -> Result<[u8; XXH3_SECRET_SIZE], Xxh3Error> {
    secret
        .try_into()
        .map_err(|_| Xxh3Error::InvalidSecretSize(secret.len()))
}

/* ######################################################################### */

/// The README's examples, compiled and run as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "size_of")]
    use size_of::TotalSize;

    const TEST_DATA: &[u8] = b"Hello, world!";
    const TEST_SECRET: [u8; XXH3_SECRET_SIZE] = const_custom_default_secret(1);
    /// Input lengths covering each of xxh3's size tiers and QuickXxh3Hasher's registers.
    const TEST_LENGTHS: [usize; 14] = [0, 3, 8, 16, 17, 25, 31, 32, 33, 100, 200, 240, 241, 1000];

    /**
    Hashes of `test_input(len)` by the reference C implementation of xxh3
    (xxHash 0.8.3), to catch any change in them, e.g. with an xxhash-rust
    upgrade. Columns: the default [CustomXxh3Hasher], xxh3's defaults,
    seed 42, [TEST_SECRET], and [TEST_SECRET] with seed 7 (as derived by
    [seeded_secret]).
    */
    #[rustfmt::skip]
    const KNOWN_HASHES: [(usize, [u64; 5]); 14] = [
        (0,    [0x80822ed4294443e6, 0x2d06800538d394c2, 0xb029411ff43d84d2, 0x63b572f6de50a057, 0x5580fbcd07d0887a]),
        (3,    [0x95831261638fd6b6, 0xa9088dda485b481c, 0x3a6eb7a191052c81, 0x962ee7d551766d62, 0x6b010b97f3e3a63b]),
        (8,    [0xc5aac67c7fb41165, 0x60539db630471163, 0x53a895ca319fab31, 0x1f6e9fdca1201186, 0x89d1787ae5f84d83]),
        (16,   [0xf58d560ef36dc2be, 0xb8c859b0f030b585, 0x6b1b54f65d114c69, 0x5e0054478767b7ec, 0x3a51e136ad54394d]),
        (17,   [0x8632c46eb570e159, 0x714a04408e79b80f, 0x148ada809b3845dd, 0x92506c214b19ed1b, 0x5b55ac4918aea4de]),
        (25,   [0x66002123972aab00, 0x0e7268538eb5e5a3, 0xceb9fefa3dc148b2, 0xb5e153ab4c5c736f, 0xbc1a64d6aaeb522d]),
        (31,   [0xe327be4e8ce3feff, 0xed41ac283d0674b3, 0xa4d64e9fc325c61d, 0xfbd59fe858b382b0, 0x3cf9876d696350fc]),
        (32,   [0x78e77d1ae1b0b7fc, 0x19ff4ee1d6ba1a55, 0xdc188514409a9166, 0x5b44bf66a382bea6, 0x1686aeabb8ac70b0]),
        (33,   [0x507516a7b7d43a8b, 0x3e44983ad21679c8, 0x9f3df11bfff1c982, 0xfd1c8b264247be96, 0xacb792537a63d81c]),
        (100,  [0xcf601930ae62ddc5, 0xb5937857f0d78c9f, 0x223ce4409957d0ce, 0x8d31013832bcb124, 0x6d498d361ad18589]),
        (200,  [0x4cabd59b24723b7d, 0x746cd0025327bf5b, 0xb04cc37ae5a4a48d, 0x63a59acfaaa20856, 0xa65863891e5c72c6]),
        (240,  [0x3c49c036e345306f, 0x64556dc6b462a6cf, 0x722964f8a7f16de3, 0xe1b013642eaa19d6, 0x66cdc2a808362c40]),
        (241,  [0x56008eff81269e60, 0x8beadd3a8874fe17, 0x59fdc74e63a7aee7, 0x35969643e9fd05d4, 0x87b93dfa8fa26869]),
        (1000, [0x89c60f53be59f9c2, 0x6c4f14bd97bd9e82, 0xf0f163846cbf0c33, 0xed03350ea6a70c2d, 0x6807f2033fa614bc]),
    ];

    fn test_input(len: usize) -> Vec<u8> {
        (0..len).map(|i: usize| (i * 7 + 3) as u8).collect()
    }

    fn digest(mut hasher: CustomXxh3Hasher, input: &[u8]) -> u64 {
        hasher.write(input);
        hasher.finish()
    }

    /// An [Xxh3Hashable] without a [Hash] impl, hashing as its raw bytes.
    struct TestBytes(&'static [u8]);

    impl Xxh3Hashable for TestBytes {
        fn xxh3<H: Hasher>(&self, state: &mut H) {
            state.write(self.0);
        }

        fn xxh3_digest(&self) -> u64 {
            hash_bytes(self.0)
        }
    }

    #[test]
    fn test_default_hash_stability() {
        let mut hasher1 = CustomXxh3Hasher::new_xxh3_defaults();
        let mut hasher2 = CustomXxh3Hasher::new_xxh3_defaults();

        hasher1.write(TEST_DATA);
        hasher2.write(TEST_DATA);

        assert_eq!(
            hasher1.finish(),
            hasher2.finish(),
            "Default XXH3 hashes should match"
        );
    }

    #[test]
    fn test_custom_hash_stability() {
        let mut hasher1 = CustomXxh3Hasher::default();
        let mut hasher2 = CustomXxh3Hasher::default();

        hasher1.write(TEST_DATA);
        hasher2.write(TEST_DATA);

        assert_eq!(
            hasher1.finish(),
            hasher2.finish(),
            "Custom XXH3 hashes should match"
        );
    }

    #[test]
    fn test_known_hashes() {
        for (len, expected) in KNOWN_HASHES {
            let input: Vec<u8> = test_input(len);
            let streaming: [u64; 5] = [
                digest(CustomXxh3Hasher::default(), &input),
                digest(CustomXxh3Hasher::new_xxh3_defaults(), &input),
                digest(CustomXxh3Hasher::with_seed(42), &input),
                digest(CustomXxh3Hasher::with_secret(&TEST_SECRET).unwrap(), &input),
                digest(
                    CustomXxh3Hasher::with_secret_and_seed(&TEST_SECRET, 7).unwrap(),
                    &input,
                ),
            ];
            assert_eq!(streaming, expected, "streaming, {len} bytes");
            assert_eq!(hash_bytes(&input), expected[0], "hash_bytes, {len} bytes");
            assert_eq!(
                hash_bytes_default(&input),
                expected[1],
                "hash_bytes_default, {len} bytes"
            );

            let mut quick: QuickXxh3Hasher = QuickXxh3Hasher::default();
            quick.write(&input);
            assert_eq!(quick.finish(), expected[0], "quick, {len} bytes");
            let mut quick: QuickXxh3Hasher<true> = QuickXxh3Hasher::with_seed(42);
            quick.write(&input);
            assert_eq!(quick.finish(), expected[2], "seeded quick, {len} bytes");
        }
    }

    #[test]
    fn test_seeded_secret_matches_xxh3() {
        let default_secret: [u8; XXH3_SECRET_SIZE] = const_custom_default_secret(0);
        for seed in [0, 1, XXH3_SECRET_SEED, u64::MAX] {
            assert_eq!(
                seeded_secret(&default_secret, seed),
                const_custom_default_secret(seed),
                "seed {seed:#x}"
            );
        }
    }

    #[test]
    fn test_secret_and_seed_both_matter() {
        let other_secret: [u8; XXH3_SECRET_SIZE] = const_custom_default_secret(2);
        let with = |secret: &[u8], seed: u64| -> CustomXxh3Hasher {
            CustomXxh3Hasher::with_secret_and_seed(secret, seed).unwrap()
        };
        for len in TEST_LENGTHS {
            let input: Vec<u8> = test_input(len);
            let expected: u64 = digest(with(&TEST_SECRET, 7), &input);
            assert_ne!(
                digest(with(&other_secret, 7), &input),
                expected,
                "secret ignored, {len} bytes"
            );
            assert_ne!(
                digest(with(&TEST_SECRET, 8), &input),
                expected,
                "seed ignored, {len} bytes"
            );
            assert_eq!(
                digest(with(&TEST_SECRET, 0), &input),
                digest(CustomXxh3Hasher::with_secret(&TEST_SECRET).unwrap(), &input),
                "seed 0 should equal no seed, {len} bytes"
            );
        }
    }

    #[test]
    fn test_change_seed_keeps_secret() {
        let seeded = |secret: &[u8]| -> CustomXxh3Hasher {
            CustomXxh3Hasher::with_secret_and_seed(secret, 5).unwrap()
        };
        // (original, expected after change_seed(5))
        let cases: [(CustomXxh3Hasher, CustomXxh3Hasher); 4] = [
            (CustomXxh3Hasher::default(), seeded(&XXH3_SECRET)),
            (
                CustomXxh3Hasher::with_secret(&TEST_SECRET).unwrap(),
                seeded(&TEST_SECRET),
            ),
            (
                CustomXxh3Hasher::with_seed(1),
                CustomXxh3Hasher::with_seed(5),
            ),
            (
                CustomXxh3Hasher::new_xxh3_defaults(),
                CustomXxh3Hasher::with_seed(5),
            ),
        ];
        for (i, (original, expected)) in cases.into_iter().enumerate() {
            let mut changed: CustomXxh3Hasher = original.clone();
            changed.change_seed(5);
            let mut restored: CustomXxh3Hasher = changed.clone();
            restored.change_seed(original.seed());
            for len in TEST_LENGTHS {
                let input: Vec<u8> = test_input(len);
                assert_eq!(
                    digest(changed.clone(), &input),
                    digest(expected.clone(), &input),
                    "case {i}: seed changed, {len} bytes"
                );
                assert_eq!(
                    digest(restored.clone(), &input),
                    digest(original.clone(), &input),
                    "case {i}: seed restored, {len} bytes"
                );
            }
        }
    }

    #[test]
    fn test_build_hasher_keeps_config() {
        let configs: [fn() -> CustomXxh3Hasher; 4] = [
            CustomXxh3Hasher::default,
            || CustomXxh3Hasher::with_seed(42),
            || CustomXxh3Hasher::with_secret(&TEST_SECRET).unwrap(),
            || CustomXxh3Hasher::with_secret_and_seed(&TEST_SECRET, 42).unwrap(),
        ];
        for (i, config) in configs.iter().enumerate() {
            let mut expected: CustomXxh3Hasher = config();
            TEST_DATA.hash(&mut expected);
            // input written to the builder must not carry over to built hashers
            let mut builder: CustomXxh3Hasher = config();
            builder.write(&test_input(300));
            assert_eq!(builder.hash_one(TEST_DATA), expected.finish(), "config {i}");
        }
    }

    #[test]
    fn test_invalid_secret_size() {
        let error: Xxh3Error = CustomXxh3Hasher::with_secret(&[0; 10]).unwrap_err();
        assert_eq!(error, Xxh3Error::InvalidSecretSize(10));
        let error: Box<dyn Error> = Box::new(error);
        assert_eq!(
            error.to_string(),
            "invalid secret size: 10 bytes, expected 192"
        );
    }

    #[test]
    fn test_random_builder_is_consistent() {
        let builder: RandomXxh3Builder = RandomXxh3Builder::new();
        let cloned: RandomXxh3Builder = builder.clone();
        assert_eq!(builder.hash_one(TEST_DATA), builder.hash_one(TEST_DATA));
        assert_eq!(cloned.hash_one(TEST_DATA), builder.hash_one(TEST_DATA));

        // the hashes of CustomXxh3Hasher::with_seed() with the builder's seed
        let mut expected: CustomXxh3Hasher = CustomXxh3Hasher::with_seed(builder.seed);
        TEST_DATA.hash(&mut expected);
        assert_eq!(builder.hash_one(TEST_DATA), expected.finish());
    }

    /// Check that hash_batch() hashes as hashing the items one by one.
    fn check_hash_batch<T: Hash>(items: &[T]) {
        let mut expected: CustomXxh3Hasher = CustomXxh3Hasher::default();
        items.iter().for_each(|item: &T| item.hash(&mut expected));
        let mut hasher: CustomXxh3Hasher = CustomXxh3Hasher::default();
        assert_eq!(hasher.hash_batch(items), expected.finish());
    }

    #[test]
    fn test_hash_batch_matches_items() {
        check_hash_batch(&test_input(1000));
        check_hash_batch(&(0..1000u64).collect::<Vec<u64>>());
        check_hash_batch(&[(1u32, 'a'), (2, 'b')]);
        check_hash_batch(&["", "short", "long ".repeat(100).as_str()]);
    }

    #[test]
    fn test_quick_builder_matches_default() {
        let builder: QuickXxh3Builder = QuickXxh3Builder::default();
        for len in TEST_LENGTHS {
            let input: Vec<u8> = test_input(len);
            let mut expected: CustomXxh3Hasher = CustomXxh3Hasher::default();
            input.hash(&mut expected);
            assert_eq!(builder.hash_one(&input), expected.finish(), "{len} bytes");
        }
    }

    #[test]
    fn test_map_aliases() {
        let mut map: Xxh3HashMap<&str, u32> = Xxh3HashMap::default();
        map.insert("key", 1);
        let mut random: RandomXxh3HashMap<&str, u32> = RandomXxh3HashMap::default();
        random.insert("key", 1);
        assert_eq!(map["key"], random["key"]);

        // stable hashes: sets built alike iterate alike
        let set: Xxh3HashSet<u64> = (0..100).collect();
        let again: Xxh3HashSet<u64> = (0..100).collect();
        assert!(set.iter().eq(again.iter()));
        let random: RandomXxh3HashSet<u64> = (0..100).collect();
        assert_eq!(random, set.iter().copied().collect());
    }

    #[test]
    fn test_xxh3_wrapper_uses_xxh3() {
        let wrapped: Xxh3Wrapper<TestBytes> = Xxh3Wrapper(TestBytes(TEST_DATA));
        assert_eq!(hash_item(&wrapped), wrapped.0.xxh3_digest());
    }

    #[cfg(feature = "size_of")]
    #[test]
    fn test_size_of() {
        let size: TotalSize = CustomXxh3Hasher::default().size_of();
        assert_eq!(size.total_bytes(), size_of::<CustomXxh3Hasher>());
        assert_eq!(size.distinct_allocations(), 0);

        let mut quick: QuickXxh3Hasher = QuickXxh3Hasher::default();
        quick.write(&test_input(2 * QUICK_BUF_SIZE));
        let size: TotalSize = quick.size_of();
        assert_eq!(
            size.total_bytes(),
            size_of::<QuickXxh3Hasher>() + size_of::<CustomXxh3Hasher>()
        );
        assert_eq!(size.distinct_allocations(), 1);
    }

    /// Check that the quick hasher hashes as the streaming one, for every length up to 3 buffers.
    fn check_quick_matches_streaming<const SEEDED: bool>(
        new_quick: impl Fn() -> QuickXxh3Hasher<SEEDED>,
        new_streaming: impl Fn() -> CustomXxh3Hasher,
    ) {
        // Miri runs this far slower, so it gets lengths only up to just past the buffer
        let max_len: usize = if cfg!(miri) {
            QUICK_BUF_SIZE + 32
        } else {
            3 * QUICK_BUF_SIZE
        };
        let data: Vec<u8> = test_input(max_len);
        for len in 0..data.len() {
            let input: &[u8] = &data[..len];
            let expected: u64 = digest(new_streaming(), input);

            let mut quick: QuickXxh3Hasher<SEEDED> = new_quick();
            quick.write(input);
            assert_eq!(
                quick.finish(),
                expected,
                "seeded: {SEEDED}, one write of {len} bytes"
            );

            // several writes, combining in the register and crossing its and
            // the buffer's size at different points
            for size in [1, 2, 3, 5, 8, 13] {
                let mut quick: QuickXxh3Hasher<SEEDED> = new_quick();
                input
                    .chunks(size)
                    .for_each(|chunk: &[u8]| quick.write(chunk));
                assert_eq!(
                    quick.finish(),
                    expected,
                    "seeded: {SEEDED}, writes of {size} bytes, {len} in total"
                );
            }

            // byte by byte with write_u8(), as e.g. the 0xff that ends a str goes
            let mut quick: QuickXxh3Hasher<SEEDED> = new_quick();
            input.iter().for_each(|byte: &u8| quick.write_u8(*byte));
            assert_eq!(
                quick.finish(),
                expected,
                "seeded: {SEEDED}, write_u8() of {len} bytes"
            );
        }
    }

    #[test]
    fn test_quick_hasher_matches_streaming() {
        check_quick_matches_streaming(QuickXxh3Hasher::default, CustomXxh3Hasher::default);
        check_quick_matches_streaming(QuickXxh3Hasher::new, CustomXxh3Hasher::new);
        check_quick_matches_streaming(
            || QuickXxh3Hasher::with_seed(42),
            || CustomXxh3Hasher::with_seed(42),
        );
    }

    /// An empty write changes nothing, wherever the input stands: registers, buffer or spilled.
    #[test]
    fn test_empty_write_at_any_length() {
        let data: Vec<u8> = test_input(QUICK_BUF_SIZE + 32);
        for len in 0..data.len() {
            let input: &[u8] = &data[..len];
            let mut quick: QuickXxh3Hasher = QuickXxh3Hasher::default();
            quick.write(input);
            quick.write(&[]);
            assert_eq!(quick.finish(), hash_bytes(input), "{len} bytes");

            let mut seeded: QuickXxh3Hasher<true> = QuickXxh3Hasher::with_seed(42);
            seeded.write(input);
            seeded.write(&[]);
            assert_eq!(
                seeded.finish(),
                xxh3_64_with_seed(input, 42),
                "seeded, {len} bytes"
            );
        }
        // 31 chars and the 0xff that ends a str, then the empty str's write
        let key: (&str, &str) = ("0123456789012345678901234567890", "");
        let mut map: Xxh3HashMap<(&str, &str), u32> = Xxh3HashMap::default();
        map.insert(key, 1);
        assert_eq!(map.get(&key), Some(&1));
    }

    /// The seed counts past 240 bytes too, streaming and spilled, whatever xxhash-rust is built.
    #[test]
    fn test_seed_applies_to_long_inputs() {
        for len in [241, 256, 1000, 5000] {
            let input: Vec<u8> = test_input(len);
            let expected: u64 = xxh3_64_with_seed(&input, 42);
            assert_ne!(expected, xxh3_64(&input), "{len} bytes");
            assert_eq!(
                digest(CustomXxh3Hasher::with_seed(42), &input),
                expected,
                "streaming, {len} bytes"
            );
            let mut reseeded: CustomXxh3Hasher = CustomXxh3Hasher::new_xxh3_defaults();
            reseeded.change_seed(42);
            assert_eq!(digest(reseeded, &input), expected, "reseeded, {len} bytes");
            let mut quick: QuickXxh3Hasher<true> = QuickXxh3Hasher::with_seed(42);
            quick.write(&input);
            assert_eq!(quick.finish(), expected, "quick, {len} bytes");
        }
    }

    /// The one seed the docs of `with_secret_and_seed()` except, and only where they say.
    #[test]
    fn test_top_bit_seed_exception() {
        let unseeded = || -> CustomXxh3Hasher { CustomXxh3Hasher::with_secret(&TEST_SECRET).unwrap() };
        let seeded = || -> CustomXxh3Hasher {
            CustomXxh3Hasher::with_secret_and_seed(&TEST_SECRET, 1 << 63).unwrap()
        };
        for len in 0..=300 {
            let input: Vec<u8> = test_input(len);
            let same: bool = digest(seeded(), &input) == digest(unseeded(), &input);
            assert_eq!(same, len == 0 || (4..=16).contains(&len), "{len} bytes");
        }
    }

    /// One integer write of each width, after `before` bytes, against the same bytes by `write()`.
    fn check_integer_writes<const SEEDED: bool>(new: impl Fn() -> QuickXxh3Hasher<SEEDED>) {
        let data: Vec<u8> = test_input(QUICK_BUF_SIZE + 32);
        let value: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
        for before in 0..data.len() {
            let check = |name: &str, write: &dyn Fn(&mut QuickXxh3Hasher<SEEDED>), bytes: &[u8]| {
                let mut expected: QuickXxh3Hasher<SEEDED> = new();
                expected.write(&data[..before]);
                expected.write(bytes);
                expected.write(&data[..3]);

                let mut quick: QuickXxh3Hasher<SEEDED> = new();
                quick.write(&data[..before]);
                write(&mut quick);
                quick.write(&data[..3]);
                assert_eq!(
                    quick.finish(),
                    expected.finish(),
                    "seeded: {SEEDED}, {name} after {before} bytes"
                );
            };
            check("u16", &|h| h.write_u16(value as u16), &(value as u16).to_ne_bytes());
            check("u32", &|h| h.write_u32(value as u32), &(value as u32).to_ne_bytes());
            check("u64", &|h| h.write_u64(value as u64), &(value as u64).to_ne_bytes());
            check("u128", &|h| h.write_u128(value), &value.to_ne_bytes());
            check("usize", &|h| h.write_usize(value as usize), &(value as usize).to_ne_bytes());
            check("i64", &|h| h.write_i64(value as i64), &(value as i64).to_ne_bytes());
        }
    }

    #[test]
    fn test_integer_writes_match_their_bytes() {
        check_integer_writes(QuickXxh3Hasher::new);
        check_integer_writes(|| QuickXxh3Hasher::with_seed(42));
        // a key of a few integers, as a map hashes it
        let key: (u64, u64, u32) = (1, u64::MAX, 7);
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend(key.0.to_ne_bytes());
        bytes.extend(key.1.to_ne_bytes());
        bytes.extend(key.2.to_ne_bytes());
        assert_eq!(hash_item(&key), hash_bytes(&bytes));
    }

    #[test]
    fn test_hash_item() {
        let items: [&str; 3] = ["", "short", &"long ".repeat(QUICK_BUF_SIZE)];
        for item in items {
            let mut hasher: CustomXxh3Hasher = CustomXxh3Hasher::default();
            item.hash(&mut hasher);
            assert_eq!(hash_item(&item), hasher.finish(), "{} bytes", item.len());
        }
        assert_eq!(hash_item(&42u64), hash_bytes(&42u64.to_ne_bytes()), "u64");
    }

    #[test]
    fn test_random_hashes() {
        let mut hasher1 = RandomXxh3Builder::new().build_hasher();
        let mut hasher2 = RandomXxh3Builder::new().build_hasher();

        hasher1.write(TEST_DATA);
        hasher2.write(TEST_DATA);

        assert_ne!(
            hasher1.finish(),
            hasher2.finish(),
            "Random hashes should differ"
        );
    }
}
