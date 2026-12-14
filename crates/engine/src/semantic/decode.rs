//! The readings of one value that analyzers look at.
//!
//! An attacker can encode a payload as many times as the backend will decode
//! it: a framework decodes the query once, an application decodes a value it
//! expects to be encoded, a template engine resolves entities. The analyzers
//! therefore see the value as sent and after each further round of decoding,
//! until a round changes nothing.

use crate::transform::{html_entity_decode, url_decode};

/// Rounds of decoding after the value as sent. Each round can only shorten
/// the value, so the work is bounded by this times the value's length.
const MAX_ROUNDS: usize = 3;
/// The value as sent, then each distinct result of decoding it again:
/// percent escapes (including `%uXXXX`) and HTML entities. Also whether
/// decoding came to an end: a value that still changes after the last round
/// was not seen the way a backend that keeps decoding sees it.
pub(crate) fn readings(value: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut readings = vec![value.to_vec()];
    for _ in 0..MAX_ROUNDS {
        let last = readings.last().map(Vec::as_slice).unwrap_or_default();
        let next = html_entity_decode(&url_decode(last, true));
        if next == last {
            return (readings, true);
        }
        readings.push(next);
    }
    let last = readings.last().map(Vec::as_slice).unwrap_or_default();
    let done = html_entity_decode(&url_decode(last, true)) == last;
    (readings, done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_round_of_decoding_is_a_reading() {
        let (readings, done) = readings(b"%252e%252e%252f");
        assert!(done);
        assert_eq!(
            readings,
            [
                b"%252e%252e%252f".to_vec(),
                b"%2e%2e%2f".to_vec(),
                b"../".to_vec()
            ]
        );
        assert_eq!(super::readings(b"plain").0, [b"plain".to_vec()]);
        assert_eq!(
            super::readings(b"&lt;script&gt;").0.last().unwrap(),
            b"<script>"
        );
    }

    #[test]
    fn decoding_stops_after_a_few_rounds() {
        // Four layers of encoding: the last one stays encoded.
        let (readings, done) = readings(b"%25252527");
        assert_eq!(readings.len(), 1 + MAX_ROUNDS);
        assert_eq!(readings.last().unwrap(), b"%27");
        assert!(!done);
        // Exactly as many layers as rounds: decoding came to an end.
        assert!(super::readings(b"%252527").1);
    }
}
