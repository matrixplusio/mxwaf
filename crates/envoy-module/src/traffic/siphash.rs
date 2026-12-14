//! SipHash-2-4 (Aumasson and Bernstein, 2012), written out here because the
//! sketches it feeds are merged across proxies and kept for weeks: the hash
//! must not change with a toolchain, as the standard library's hashers may.
//! The standard library's `SipHasher` is deprecated; it is only used in the
//! tests, to check this one against.

/// The 16-byte key as the reference implementation reads it: two
/// little-endian words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Key {
    pub(crate) k0: u64,
    pub(crate) k1: u64,
}

impl Key {
    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        let mut low = [0u8; 8];
        let mut high = [0u8; 8];
        low.copy_from_slice(&bytes[..8]);
        high.copy_from_slice(&bytes[8..]);
        Self {
            k0: u64::from_le_bytes(low),
            k1: u64::from_le_bytes(high),
        }
    }
}

struct State {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl State {
    fn round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    fn compress(&mut self, word: u64) {
        self.v3 ^= word;
        self.round();
        self.round();
        self.v0 ^= word;
    }
}

/// SipHash-2-4 of the bytes of `parts` taken one after another, as if they
/// were one message.
pub(crate) fn hash(key: Key, parts: &[&[u8]]) -> u64 {
    let mut state = State {
        v0: key.k0 ^ 0x736f_6d65_7073_6575,
        v1: key.k1 ^ 0x646f_7261_6e64_6f6d,
        v2: key.k0 ^ 0x6c79_6765_6e65_7261,
        v3: key.k1 ^ 0x7465_6462_7974_6573,
    };
    let mut tail = [0u8; 8];
    let mut held = 0usize;
    let mut length = 0u64;
    for part in parts {
        length = length.wrapping_add(part.len() as u64);
        for &byte in *part {
            tail[held] = byte;
            held += 1;
            if held == 8 {
                state.compress(u64::from_le_bytes(tail));
                held = 0;
            }
        }
    }
    let mut last = (length & 0xff) << 56;
    for (index, &byte) in tail[..held].iter().enumerate() {
        last |= u64::from(byte) << (8 * index);
    }
    state.compress(last);
    state.v2 ^= 0xff;
    for _ in 0..4 {
        state.round();
    }
    state.v0 ^ state.v1 ^ state.v2 ^ state.v3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_key() -> Key {
        let mut bytes = [0u8; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = index as u8;
        }
        Key::from_bytes(bytes)
    }

    fn message(length: usize) -> Vec<u8> {
        (0..length).map(|index| index as u8).collect()
    }

    #[test]
    fn matches_the_vectors_of_the_paper() {
        // Appendix A of the paper (15 bytes) and the first entry of the
        // reference implementation's `vectors.h` (no bytes), key 00..0f and
        // message 00, 01, ...
        let key = reference_key();
        assert_eq!(hash(key, &[&message(0)]), 0x726f_db47_dd0e_0e31);
        assert_eq!(hash(key, &[&message(15)]), 0xa129_ca61_49be_45e5);
    }

    #[test]
    #[allow(deprecated)]
    fn matches_the_standard_library_on_every_length_and_split() {
        use std::hash::Hasher as _;
        let key = Key::from_bytes(*b"mxwaf-test-key!!");
        for length in 0..=80 {
            let bytes: Vec<u8> = (0..length).map(|index| (index * 37 + 11) as u8).collect();
            let mut reference = std::hash::SipHasher::new_with_keys(key.k0, key.k1);
            reference.write(&bytes);
            let expected = reference.finish();
            assert_eq!(hash(key, &[&bytes]), expected, "length {length}");
            for split in 0..=length {
                let (first, second) = bytes.split_at(split);
                assert_eq!(hash(key, &[first, second]), expected, "split {split}");
            }
        }
    }

    #[test]
    fn the_key_changes_the_hash() {
        let a = hash(Key::from_bytes([1; 16]), &[b"203.0.113.7"]);
        let b = hash(Key::from_bytes([2; 16]), &[b"203.0.113.7"]);
        assert_ne!(a, b);
    }
}
