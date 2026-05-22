// SPDX-License-Identifier: CC0-1.0

//! Implementation of the Scrubber role for PSBT v2 (BIP-370).
//!
//! The Scrubber produces a copy of a PSBT that contains only the privacy-insensitive fields.

use crate::prelude::*;
use crate::v2::{Global, Input, Output, Psbt};

/// Implements the Scrubber role for PSBT v2.
///
/// The scrubber copies only privacy-insensitive PSBT fields into a fresh PSBT.
/// All fields that could reveal wallet structure are dropped before the PSBT is handed across a trust boundary.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scrubber(Psbt);

impl Scrubber {
    /// Creates a `Scrubber` from `psbt`.
    pub fn new(psbt: Psbt) -> Self {
        Self(psbt)
    }

    /// Returns a scrubbed copy of the PSBT with all sensitive fields removed.
    pub fn scrub(self) -> Psbt {
        let p = self.0;
        Psbt {
            global: scrub_global(p.global),
            inputs: p.inputs.into_iter().map(scrub_input).collect(),
            outputs: p.outputs.into_iter().map(scrub_output).collect(),
        }
    }

    /// Returns the inner [`Psbt`] without scrubbing.
    pub fn psbt(self) -> Psbt {
        self.0
    }
}

fn scrub_global(g: Global) -> Global {
    Global {
        version: g.version,
        tx_version: g.tx_version,
        fallback_lock_time: g.fallback_lock_time,
        tx_modifiable_flags: g.tx_modifiable_flags,
        input_count: g.input_count,
        output_count: g.output_count,
        xpubs: BTreeMap::new(),
        #[cfg(feature = "silent-payments")]
        sp_ecdh_shares: BTreeMap::new(),
        #[cfg(feature = "silent-payments")]
        sp_dleq_proofs: BTreeMap::new(),
        proprietaries: BTreeMap::new(),
        unknowns: BTreeMap::new(),
    }
}

fn scrub_input(i: Input) -> Input {
    Input {
        previous_txid: i.previous_txid,
        spent_output_index: i.spent_output_index,
        sequence: i.sequence,
        min_time: i.min_time,
        min_height: i.min_height,
        non_witness_utxo: i.non_witness_utxo,
        witness_utxo: i.witness_utxo,
        partial_sigs: i.partial_sigs,
        sighash_type: i.sighash_type,
        redeem_script: i.redeem_script,
        witness_script: i.witness_script,
        bip32_derivations: BTreeMap::new(),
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
        #[cfg(feature = "silent-payments")]
        sp_ecdh_shares: BTreeMap::new(),
        #[cfg(feature = "silent-payments")]
        sp_dleq_proofs: BTreeMap::new(),
        proprietaries: BTreeMap::new(),
        unknowns: BTreeMap::new(),
    }
}

fn scrub_output(o: Output) -> Output {
    Output {
        amount: o.amount,
        script_pubkey: o.script_pubkey,
        redeem_script: None,
        witness_script: None,
        bip32_derivations: BTreeMap::new(),
        tap_internal_key: None,
        tap_tree: None,
        tap_key_origins: BTreeMap::new(),
        #[cfg(feature = "silent-payments")]
        sp_v0_info: None,
        #[cfg(feature = "silent-payments")]
        sp_v0_label: None,
        proprietaries: BTreeMap::new(),
        unknowns: BTreeMap::new(),
    }
}
