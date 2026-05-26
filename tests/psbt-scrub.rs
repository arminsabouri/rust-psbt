//! Scrubber (Privacy PSBT) test vector executor.
//!
//! Data-driven runner that reads `tests/data/psbt-scrub.json` and exercises
//! the appropriate Scrubber against every case. Each entry in the file is a
//! `{description, version, input, output}` tuple of hex-encoded PSBTs. The
//! `version` field selects which Scrubber to use
//!
//! Regenerate the vectors with:
//! ```text
//! cargo run --example gen-scrub-vectors \
//!     --features "std base64 serde silent-payments" \
//!     > tests/data/psbt-scrub.json
//! ```

#![cfg(all(feature = "std", feature = "base64", feature = "serde"))]

mod util;

use std::sync::OnceLock;

use psbt_v2::{v0, v2};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct TestFile {
    #[allow(dead_code)]
    description: String,
    #[allow(dead_code)]
    version: String,
    cases: Vec<TestCase>,
}

#[derive(Debug, Deserialize)]
struct TestCase {
    description: String,
    version: u8,
    input: String,
    output: String,
}

fn vectors() -> &'static [TestCase] {
    static VECTORS: OnceLock<TestFile> = OnceLock::new();
    let file = VECTORS.get_or_init(|| {
        let data: &str = include_str!("data/psbt-scrub.json");
        serde_json::from_str(data).expect("failed to deserialise psbt-scrub.json")
    });
    assert_eq!(file.version, "1.0");
    &file.cases
}

#[test]
fn scrub_matches_expected_output() {
    for (idx, case) in vectors().iter().enumerate() {
        match case.version {
            0 => {
                let input = util::hex_psbt_v0(&case.input).expect("input v0 PSBT must parse");
                let expected = util::hex_psbt_v0(&case.output).expect("output v0 PSBT must parse");
                let scrubbed = v0::Scrubber::new(input).scrub();
                assert_eq!(
                    scrubbed, expected,
                    "v0 scrub mismatch for case {}: {}",
                    idx, case.description
                );
            }
            2 => {
                let input = util::hex_psbt_v2(&case.input).expect("input v2 PSBT must parse");
                let expected = util::hex_psbt_v2(&case.output).expect("output v2 PSBT must parse");
                let scrubbed = v2::Scrubber::new(input).scrub();
                assert_eq!(
                    scrubbed, expected,
                    "v2 scrub mismatch for case {}: {}",
                    idx, case.description
                );
            }
            v => panic!("unsupported PSBT version {} in case {}: {}", v, idx, case.description),
        }
    }
}
