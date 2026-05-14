// SPDX-License-Identifier: CC0-1.0

//! Implementation of the Scrubber role as defined in the Privacy PSBT spec.
//!
//! The Scrubber produces a copy of a PSBT that contains only the fields safe to
//! hand to an untrusted party (combiner, external coordinator, payjoin peer, etc.).
//! Sensitive fields — derivation paths, preimages, taptree internals, proprietary
//! and unknown extensions — are zeroed out.

use crate::prelude::*;
use crate::v2::{Global, Input, Output, Psbt};

/// Implements the Scrubber role.
///
/// The scrubber copies only privacy-insensitive PSBT fields into a fresh PSBT.
/// All fields that could reveal wallet structure (BIP-32 derivation paths,
/// hash preimages, taproot internals, proprietary/unknown extensions) are
/// dropped before the PSBT is handed across a trust boundary.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scrubber(Psbt);

impl Scrubber {
    /// Creates a `Scrubber` from `psbt`.
    pub fn new(psbt: Psbt) -> Self { Self(psbt) }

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
    pub fn psbt(self) -> Psbt { self.0 }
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

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
    use bitcoin::hashes::Hash;
use bitcoin::key::{PublicKey, XOnlyPublicKey};
    use bitcoin::{Amount, OutPoint, ScriptBuf, Txid, TxOut};

    use super::*;
    use crate::v2::{Global, Input, Output, Psbt};

    fn dummy_outpoint() -> OutPoint {
        OutPoint { txid: Txid::all_zeros(), vout: 0 }
    }

    fn dummy_output() -> Output {
        Output::new(TxOut { value: Amount::from_sat(50_000), script_pubkey: ScriptBuf::new() })
    }

    #[test]
    fn scrub_strips_sensitive_fields() {
        let xpub = Xpub::from_str(
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC8M2Ymz2oNL5erHTAmWqQjUhJ3vSq3fLMjN\
             jFdxHb9eHjv2kSVmDAHT5NiLhCRKkYnBYJoG6GHrE",
        )
        .unwrap();
        let key_source = (Fingerprint::default(), DerivationPath::default());

        let mut global = Global::default();
        global.xpubs.insert(xpub, key_source.clone());
        global.input_count = 1;
        global.output_count = 1;

        let pk = PublicKey::from_str(
            "02eebc61d5c1a5e54e3e6c14d7d53b5dcc8a56d04d19d61c3ee2a56e54789c52a2",
        )
        .unwrap();
        let xonly = XOnlyPublicKey::from_str(
            "cc8a4bc64d897bddc5fbc2f670f7a8ba0a7fcd8e0a0f1ebe00b2d82a1bef4eb3",
        )
        .unwrap();

        let mut input = Input::new(&dummy_outpoint());
        input.bip32_derivations.insert(pk, key_source.clone());
        input.tap_internal_key = Some(xonly);

        let mut output = dummy_output();
        output.bip32_derivations.insert(pk, key_source);
        output.tap_internal_key = Some(xonly);

        let psbt = Psbt { global, inputs: vec![input], outputs: vec![output] };
        let scrubbed = Scrubber::new(psbt).scrub();

        assert!(scrubbed.global.xpubs.is_empty());
        assert!(scrubbed.inputs[0].bip32_derivations.is_empty());
        assert!(scrubbed.inputs[0].tap_internal_key.is_none());
        assert!(scrubbed.outputs[0].bip32_derivations.is_empty());
        assert!(scrubbed.outputs[0].tap_internal_key.is_none());
    }

    #[test]
    fn scrub_preserves_insensitive_fields() {
        let mut global = Global::default();
        global.input_count = 1;
        global.output_count = 1;

        let witness_utxo =
            TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new() };

        let mut input = Input::new(&dummy_outpoint());
        input.witness_utxo = Some(witness_utxo.clone());
        input.sequence = Some(bitcoin::Sequence::MAX);

        let expected_amount = Amount::from_sat(50_000);
        let expected_spk = ScriptBuf::from_bytes(vec![0x51]); // OP_1
        let output =
            Output::new(TxOut { value: expected_amount, script_pubkey: expected_spk.clone() });

        let psbt = Psbt { global, inputs: vec![input], outputs: vec![output] };
        let scrubbed = Scrubber::new(psbt).scrub();

        assert_eq!(scrubbed.inputs[0].witness_utxo, Some(witness_utxo));
        assert_eq!(scrubbed.inputs[0].sequence, Some(bitcoin::Sequence::MAX));
        assert_eq!(scrubbed.inputs[0].previous_txid, Txid::all_zeros());
        assert_eq!(scrubbed.outputs[0].amount, expected_amount);
        assert_eq!(scrubbed.outputs[0].script_pubkey, expected_spk);
    }
}
