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

    use bitcoin::bip32::{DerivationPath, Xpriv};
    use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
    use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Sequence, Txid, TxOut};

    use super::*;
    use crate::v2::{Constructor, InputBuilder, Modifiable, Output, Signer, Updater};

    const NETWORK: Network = Network::Bitcoin;
    const UTXO_AMOUNT: Amount = Amount::from_sat(1_000_000);
    const SPEND_AMOUNT: Amount = Amount::from_sat(990_000);

    /// Runs the full Creator → Constructor → Updater → Signer pipeline and returns
    /// the signed PSBT ready to be handed to the Scrubber.
    fn build_signed_psbt() -> Psbt {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NETWORK, &[0xAB; 32]).unwrap();
        let path = DerivationPath::from_str("m/84'/0'/0'/0/0").unwrap();

        let child = master.derive_priv(&secp, &path).unwrap();
        let child_pk = child.to_priv().public_key(&secp);
        let master_fp = master.fingerprint(&secp);

        let utxo = TxOut {
            value: UTXO_AMOUNT,
            script_pubkey: ScriptBuf::new_p2wpkh(&child_pk.wpubkey_hash().unwrap()),
        };

        // Creator + Constructor
        let input = InputBuilder::new(&OutPoint { txid: Txid::all_zeros(), vout: 0 }).build();
        let output = Output::new(TxOut {
            value: SPEND_AMOUNT,
            script_pubkey: ScriptBuf::new_p2wpkh(&child_pk.wpubkey_hash().unwrap()),
        });
        let psbt = Constructor::<Modifiable>::default()
            .input(input)
            .output(output)
            .psbt()
            .unwrap();

        // Updater: attach witness UTXO and derivation path so the signer can find the key
        let mut psbt =
            Updater::new(psbt).unwrap().set_sequence(Sequence::MAX, 0).unwrap().psbt();
        psbt.inputs[0].witness_utxo = Some(utxo);
        psbt.inputs[0].bip32_derivations.insert(child_pk, (master_fp, path));

        // Signer
        let (signed, _signing_keys) = Signer::new(psbt).unwrap().sign(&master, &secp).unwrap();
        signed
    }

    #[test]
    fn scrub_strips_derivations_keeps_partial_sigs() {
        let signed = build_signed_psbt();

        assert!(!signed.inputs[0].bip32_derivations.is_empty(), "pre-condition: derivations set");
        assert!(!signed.inputs[0].partial_sigs.is_empty(), "pre-condition: signer added partial sig");

        let scrubbed = Scrubber::new(signed).scrub();

        assert!(scrubbed.inputs[0].bip32_derivations.is_empty(), "derivations stripped");
        assert!(!scrubbed.inputs[0].partial_sigs.is_empty(), "partial sigs survive scrub");
    }

    #[test]
    fn scrub_preserves_utxo_and_amounts() {
        let signed = build_signed_psbt();
        let scrubbed = Scrubber::new(signed).scrub();

        assert_eq!(
            scrubbed.inputs[0].witness_utxo.as_ref().unwrap().value,
            UTXO_AMOUNT,
            "witness utxo value survives scrub"
        );
        assert_eq!(scrubbed.outputs[0].amount, SPEND_AMOUNT, "output amount survives scrub");
        assert_eq!(
            scrubbed.inputs[0].previous_txid,
            Txid::all_zeros(),
            "input outpoint survives scrub"
        );
    }
}
