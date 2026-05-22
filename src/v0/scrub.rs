// SPDX-License-Identifier: CC0-1.0

//! Implementation of the Scrubber role for PSBT v0 (BIP-174).
//!
//! The Scrubber produces a copy of a PSBT that contains only the privacy-insensitive fields.
//!
use crate::prelude::*;
use crate::v0::bitcoin::{Input, Output, Psbt};

/// Implements the Scrubber role for PSBT v0.
///
/// The scrubber copies only privacy-insensitive PSBT fields into a fresh
/// PSBT. All fields that could reveal wallet structure (BIP-32 derivation
/// paths, hash preimages, taproot internals, proprietary/unknown
/// extensions) are dropped before the PSBT is handed across a trust
/// boundary.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scrubber(Psbt);

impl Scrubber {
    /// Creates a `Scrubber` from `psbt`.
    pub fn new(psbt: Psbt) -> Self {
        Self(psbt)
    }

    /// Returns a scrubbed copy of the PSBT with all sensitive v0 fields
    /// removed.
    pub fn scrub(self) -> Psbt {
        let p = self.0;
        Psbt {
            unsigned_tx: p.unsigned_tx,
            version: p.version,
            xpub: BTreeMap::new(),
            proprietary: BTreeMap::new(),
            unknown: BTreeMap::new(),
            inputs: p.inputs.into_iter().map(scrub_input).collect(),
            outputs: p.outputs.into_iter().map(scrub_output).collect(),
        }
    }

    /// Returns the inner [`Psbt`] without scrubbing.
    pub fn psbt(self) -> Psbt {
        self.0
    }
}

/// Returns a copy of the input with all privacy-sensitive v0 input fields removed.
fn scrub_input(i: Input) -> Input {
    Input {
        non_witness_utxo: i.non_witness_utxo,
        witness_utxo: i.witness_utxo,
        partial_sigs: i.partial_sigs,
        sighash_type: i.sighash_type,
        redeem_script: i.redeem_script,
        witness_script: i.witness_script,
        bip32_derivation: BTreeMap::new(),
        final_script_sig: i.final_script_sig,
        final_script_witness: i.final_script_witness,
        ripemd160_preimages: BTreeMap::new(),
        sha256_preimages: BTreeMap::new(),
        hash160_preimages: BTreeMap::new(),
        hash256_preimages: BTreeMap::new(),
        tap_key_sig: i.tap_key_sig,
        tap_script_sigs: i.tap_script_sigs,
        tap_scripts: i.tap_scripts,
        tap_key_origins: BTreeMap::new(),
        tap_internal_key: None,
        tap_merkle_root: None,
        proprietary: BTreeMap::new(),
        unknown: BTreeMap::new(),
    }
}

/// Returns a copy of the output with all privacy-sensitive v0 output fields
/// removed.
///
/// Output maps in v0 only carry wallet metadata, so every
/// field except those baked into the unsigned transaction (the `TxOut`
/// itself) is dropped.
fn scrub_output(_o: Output) -> Output {
    Output::default()
}
