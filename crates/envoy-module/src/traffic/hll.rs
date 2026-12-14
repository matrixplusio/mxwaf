//! HyperLogLog at precision 11: 2048 one-byte registers. The registers are
//! the format: the event store merges sketches of every proxy by taking each
//! register's maximum, which is exact only when every proxy hashes the same
//! way, with the same key (SipHash-2-4, see `siphash.rs`).
//!
//! Register `j` is the hash's top 11 bits; its value is one more than the
//! number of leading zeros in the remaining 53 bits (1 to 54), 0 when no
//! hash has fallen in it.

/// Bits of the hash that pick a register.
pub(crate) const PRECISION: u32 = 11;
/// Registers in one sketch.
pub(crate) const REGISTERS: usize = 1 << PRECISION;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Hll {
    registers: Box<[u8; REGISTERS]>,
}

impl std::fmt::Debug for Hll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hll({:.0})", self.estimate())
    }
}

impl Default for Hll {
    fn default() -> Self {
        Self {
            registers: Box::new([0; REGISTERS]),
        }
    }
}

impl Hll {
    pub(crate) fn add(&mut self, hash: u64) {
        let index = (hash >> (64 - PRECISION)) as usize;
        // A guard bit below the 53 that count, so that an all-zero rest gives
        // the largest value rather than 65.
        let rest = (hash << PRECISION) | (1 << (PRECISION - 1));
        let rank = rest.leading_zeros() as u8 + 1;
        let register = &mut self.registers[index];
        if rank > *register {
            *register = rank;
        }
    }

    /// Register by register, the larger: the sketch of both inputs together.
    pub(crate) fn merge(&mut self, other: &Self) {
        for (mine, theirs) in self.registers.iter_mut().zip(other.registers.iter()) {
            if *theirs > *mine {
                *mine = *theirs;
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.registers.iter().all(|&register| register == 0)
    }

    pub(crate) fn registers(&self) -> &[u8; REGISTERS] {
        &self.registers
    }

    /// The usual estimate, with linear counting for small sets (Flajolet et
    /// al. 2007). Kept here for the tests and the debug view: the event
    /// store makes its own from the merged registers.
    pub(crate) fn estimate(&self) -> f64 {
        let m = REGISTERS as f64;
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let mut sum = 0.0;
        let mut zeros = 0usize;
        for &register in self.registers.iter() {
            sum += 2f64.powi(-i32::from(register));
            if register == 0 {
                zeros += 1;
            }
        }
        let raw = alpha * m * m / sum;
        if raw <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln()
        } else {
            raw
        }
    }
}

/// Standard base64 with padding, as the design's messages carry registers.
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut bits = 0u32;
        for (index, &byte) in chunk.iter().enumerate() {
            bits |= u32::from(byte) << (16 - 8 * index);
        }
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(char::from(
                    ALPHABET[(bits >> (18 - 6 * index)) as usize & 63],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::siphash::{hash, Key};

    fn key() -> Key {
        Key::from_bytes(*b"0123456789abcdef")
    }

    fn sketch_of(range: std::ops::Range<u64>) -> Hll {
        let mut hll = Hll::default();
        for n in range {
            hll.add(hash(key(), &[&n.to_le_bytes()]));
        }
        hll
    }

    #[test]
    fn estimates_within_the_expected_error() {
        // The standard error at p=11 is 1.04 / sqrt(2048), about 2.3%; four
        // of them leave room for an unlucky key without letting a broken
        // estimator through.
        for count in [10u64, 100, 1_000, 5_000, 20_000, 100_000, 1_000_000] {
            let estimate = sketch_of(0..count).estimate();
            let error = (estimate - count as f64).abs() / count as f64;
            assert!(
                error < 0.092,
                "{count}: estimate {estimate:.0}, error {error:.4}"
            );
        }
        assert_eq!(Hll::default().estimate(), 0.0);
    }

    #[test]
    fn small_sets_are_nearly_exact() {
        let estimate = sketch_of(0..20).estimate();
        assert!((estimate - 20.0).abs() < 1.0, "{estimate}");
    }

    #[test]
    fn the_same_inputs_again_change_nothing() {
        let once = sketch_of(0..5_000);
        let mut twice = once.clone();
        for n in 0..5_000u64 {
            twice.add(hash(key(), &[&n.to_le_bytes()]));
        }
        assert_eq!(once, twice);
    }

    #[test]
    fn merging_is_the_sketch_of_the_union() {
        // Overlapping halves, as two replicas seeing some of the same visitors.
        let mut merged = sketch_of(0..60_000);
        merged.merge(&sketch_of(40_000..100_000));
        assert_eq!(merged, sketch_of(0..100_000));
        // In either order.
        let mut other = sketch_of(40_000..100_000);
        other.merge(&sketch_of(0..60_000));
        assert_eq!(other, merged);
    }

    #[test]
    fn registers_hold_the_rank_of_the_rest_of_the_hash() {
        let mut hll = Hll::default();
        // Register 0, rest starting with one 1 bit: rank 1.
        hll.add(1 << 52);
        assert_eq!(hll.registers()[0], 1);
        // Register 2047, rest all zeros: the largest rank, 54.
        hll.add(u64::MAX << 53);
        assert_eq!(hll.registers()[REGISTERS - 1], 54);
        // Register 1, three leading zeros in the rest: rank 4.
        hll.add((1 << 53) | (1 << 49));
        assert_eq!(hll.registers()[1], 4);
    }

    #[test]
    fn base64_is_the_standard_alphabet_with_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
        assert_eq!(base64(&[0; REGISTERS]).len(), 2732);
    }
}
