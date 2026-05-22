//! Scrubber (Privacy PSBT) test vector executor.
//!
//! Data-driven runner that reads `tests/data/psbt-scrub.json` and exercises
//! the [`psbt_v2::v2::Scrubber`] against every case. Each entry in the file is
//! a `{description, input, output}` triple of hex-encoded v2 PSBTs: the runner
//! parses `input`, scrubs it, and asserts equality with `output`.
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

use psbt_v2::v2::Scrubber;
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
    input: String,
    output: String,
}

fn vectors() -> &'static [TestCase] {
    static VECTORS: OnceLock<TestFile> = OnceLock::new();
    let file = VECTORS.get_or_init(|| {
        let data: &str = include_str!("data/psbt-scrub.json");
        serde_json::from_str(data).expect("failed to deserialise psbt-scrub.json")
    });
    &file.cases
}

#[test]
fn scrub_matches_expected_output() {
    for (idx, case) in vectors().iter().enumerate() {
        let input = util::hex_psbt_v2(&case.input).expect("input PSBT must be valid");
        let expected = util::hex_psbt_v2(&case.output).expect("output PSBT must be valid");

        let scrubbed = Scrubber::new(input).scrub();

        assert_eq!(scrubbed, expected, "scrub mismatch for case {}: {}", idx, case.description);
    }
}
