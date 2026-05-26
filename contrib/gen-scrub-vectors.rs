//! Generator for the Scrubber test vector file (`tests/data/psbt-scrub.json`).
//!
//! Emits a JSON object `{description, version, cases: [...]}` to stdout. Each
//! case carries its own `version` field that selects which scrubber the
//! runner exercises:
//!
//! - `version: 0` cases serialise as BIP-174 (v0) PSBTs and run through
//!   [`psbt_v2::v0::Scrubber`].
//! - `version: 2` cases serialise as BIP-370 (v2) PSBTs and run through
//!   [`psbt_v2::v2::Scrubber`].
//!
//! Cases whose fields originated in BIP-174 (BIP-32 derivations, preimages,
//! taproot internals, proprietary, unknown, MuSig2) are emitted as v0 PSBTs
//! so they actually exercise the v0 path. Cases whose fields are v2-only
//! (BIP-370 global xpubs in the v2 global map, BIP-375 silent payments)
//! stay as v2 PSBTs.
//!
//! Re-run after editing:
//! ```text
//! cargo run --example gen-scrub-vectors \
//!     --features "std base64 serde silent-payments" \
//!     > tests/data/psbt-scrub.json
//! ```
//!
//! Each case is constructed by populating a PSBT with the fields under
//! test, then building the expected post-scrub PSBT by hand. The runner
//! just parses, scrubs, and compares; the spec lives here.

use std::str::FromStr;

use psbt_v2::bitcoin::{
    absolute,
    bip32::{IntoDerivationPath, Xpub},
    ecdsa::Signature as EcdsaSignature,
    hashes::{hash160, ripemd160, sha256, sha256d, Hash},
    secp256k1::{self, Keypair, Message, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, TapSighashType},
    taproot::{
        LeafVersion, Signature as TaprootSignature, TapLeafHash, TapNodeHash, TapTree,
        TaprootBuilder,
    },
    transaction, Amount, CompressedPublicKey, OutPoint, PublicKey, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness, XOnlyPublicKey,
};
use psbt_v2::v0::bitcoin::raw as v0_raw;
use psbt_v2::{
    v0,
    v2::{Constructor, DleqProof, InputBuilder, Modifiable, Output, Psbt},
    PsbtSighashType,
};
use serde::Serialize;
use serde_json::{json, Value};

/// Test xpub borrowed from BIP-32 test vector 1.
const TEST_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

fn dummy_txid(byte: u8) -> Txid {
    Txid::from_byte_array([byte; 32])
}

fn make_script(byte: u8) -> ScriptBuf {
    ScriptBuf::from(vec![byte; 4])
}

fn make_tx_out(sats: u64, byte: u8) -> TxOut {
    TxOut { value: Amount::from_sat(sats), script_pubkey: make_script(byte) }
}

/// Minimal valid v2 PSBT with one input and one output.
fn base_v2_psbt() -> Psbt {
    let input = InputBuilder::new(&OutPoint { txid: dummy_txid(0xab), vout: 0 }).build();
    let output = Output::new(make_tx_out(50_000, 0xab));
    Constructor::<Modifiable>::default()
        .input(input)
        .output(output)
        .psbt()
        .expect("base PSBT has a determinable lock time")
}

/// Minimal valid v0 PSBT with one input and one output.
fn base_v0_psbt() -> v0::Psbt {
    let unsigned_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: dummy_txid(0xab), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![make_tx_out(50_000, 0xab)],
    };
    v0::Psbt::from_unsigned_tx(unsigned_tx).expect("unsigned tx has empty scriptSig and witness")
}

fn keypair(byte: u8) -> Keypair {
    let secp = Secp256k1::signing_only();
    let sk = SecretKey::from_slice(&[byte; 32]).expect("32-byte secret in range");
    Keypair::from_secret_key(&secp, &sk)
}

fn case_psbt_v0(description: &str, input: v0::Psbt, output: v0::Psbt) -> Value {
    json!({
        "description": description,
        "version": 0,
        "input": input.serialize_hex(),
        "output": output.serialize_hex(),
    })
}

fn case_psbt_v2(description: &str, input: Psbt, output: Psbt) -> Value {
    json!({
        "description": description,
        "version": 2,
        "input": input.serialize_hex(),
        "output": output.serialize_hex(),
    })
}

fn case_bip370_global_xpubs() -> Value {
    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/0".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v2_psbt();
    let output = base_v2_psbt();
    input.global.xpubs.insert(xpub, (fp, path));

    case_psbt_v2("BIP-370 global xpubs are stripped", input, output)
}

#[cfg(feature = "silent-payments")]
fn case_silent_payment_global_fields() -> Value {
    let secp = Secp256k1::signing_only();
    let scan_pk = CompressedPublicKey(secp256k1::PublicKey::from_keypair(&keypair(0x46)));
    let share_pk = CompressedPublicKey(secp256k1::PublicKey::from_keypair(&keypair(0x47)));
    let _ = &secp;

    let mut input = base_v2_psbt();
    let output = base_v2_psbt();
    input.global.sp_ecdh_shares.insert(scan_pk, share_pk);
    input.global.sp_dleq_proofs.insert(scan_pk, DleqProof([0xee; 64]));

    case_psbt_v2("Silent payment global ECDH shares and DLEQ proofs stripped", input, output)
}

#[cfg(feature = "silent-payments")]
fn case_silent_payment_input_fields() -> Value {
    let scan_pk = CompressedPublicKey(secp256k1::PublicKey::from_keypair(&keypair(0x48)));
    let share_pk = CompressedPublicKey(secp256k1::PublicKey::from_keypair(&keypair(0x49)));

    let mut input = base_v2_psbt();
    let output = base_v2_psbt();

    let i = &mut input.inputs[0];
    i.sp_ecdh_shares.insert(scan_pk, share_pk);
    i.sp_dleq_proofs.insert(scan_pk, DleqProof([0xff; 64]));

    case_psbt_v2("Silent payment input ECDH shares and DLEQ proofs stripped", input, output)
}

#[cfg(feature = "silent-payments")]
fn case_silent_payment_output_fields() -> Value {
    let mut input = base_v2_psbt();
    let output = base_v2_psbt();

    let o = &mut input.outputs[0];
    o.sp_v0_info = Some(vec![0xab; 66]);
    o.sp_v0_label = Some(0x1234_5678);

    case_psbt_v2("Silent payment output v0 info and label stripped", input, output)
}

fn case_bip174_input_fields() -> Value {
    let secp = Secp256k1::new();
    let kp = keypair(0x42);
    let sk = SecretKey::from_keypair(&kp);
    let pk = PublicKey::new(secp256k1::PublicKey::from_keypair(&kp));

    let sig = EcdsaSignature {
        signature: secp.sign_ecdsa(&Message::from_digest([0x55; 32]), &sk),
        sighash_type: EcdsaSighashType::All,
    };

    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/1".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v0_psbt();
    let mut output = base_v0_psbt();

    for psbt in [&mut input, &mut output] {
        let i = &mut psbt.inputs[0];
        i.witness_utxo = Some(make_tx_out(100_000, 0xcd));
        i.redeem_script = Some(make_script(0x11));
        i.witness_script = Some(make_script(0x22));
        i.partial_sigs.insert(pk, sig);
        i.sighash_type = Some(PsbtSighashType::from(EcdsaSighashType::All));
        i.final_script_sig = Some(make_script(0x33));
        let mut wit = Witness::new();
        wit.push([0x42u8; 4]);
        i.final_script_witness = Some(wit);
    }

    let i = &mut input.inputs[0];
    i.bip32_derivation.insert(pk, (fp, path));

    let preimage = b"hello world".to_vec();
    i.ripemd160_preimages.insert(ripemd160::Hash::hash(&preimage), preimage.clone());
    i.sha256_preimages.insert(sha256::Hash::hash(&preimage), preimage.clone());
    i.hash160_preimages.insert(hash160::Hash::hash(&preimage), preimage.clone());
    i.hash256_preimages.insert(sha256d::Hash::hash(&preimage), preimage);

    case_psbt_v0(
        "BIP-174 input bip32 derivations and preimages stripped; sigs and scripts preserved",
        input,
        output,
    )
}

fn case_bip174_output_fields() -> Value {
    let kp = keypair(0x43);
    let pk = PublicKey::new(secp256k1::PublicKey::from_keypair(&kp));

    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/2".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v0_psbt();
    let output = base_v0_psbt();

    let o = &mut input.outputs[0];
    o.redeem_script = Some(make_script(0x44));
    o.witness_script = Some(make_script(0x55));
    o.bip32_derivation.insert(pk, (fp, path));

    case_psbt_v0(
        "BIP-174 output redeem/witness scripts and bip32 derivations stripped",
        input,
        output,
    )
}

fn case_bip174_global_xpubs() -> Value {
    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/0".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v0_psbt();
    let output = base_v0_psbt();
    input.xpub.insert(xpub, (fp, path));

    case_psbt_v0("BIP-174 global xpubs are stripped", input, output)
}

fn case_taproot_input_key_spend() -> Value {
    let secp = Secp256k1::new();
    let kp = keypair(0x44);
    let (xonly, _parity) = XOnlyPublicKey::from_keypair(&kp);

    let schnorr = secp.sign_schnorr_no_aux_rand(&Message::from_digest([0x77; 32]), &kp);
    let tap_sig = TaprootSignature { signature: schnorr, sighash_type: TapSighashType::Default };

    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/3".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input_psbt = base_v0_psbt();
    let mut output_psbt = base_v0_psbt();

    for psbt in [&mut input_psbt, &mut output_psbt] {
        psbt.inputs[0].tap_key_sig = Some(tap_sig);
    }

    let i = &mut input_psbt.inputs[0];
    i.tap_internal_key = Some(xonly);
    i.tap_key_origins.insert(xonly, (vec![], (fp, path)));

    case_psbt_v0(
        "Taproot key-path input: internal key and key origins stripped; tap_key_sig preserved",
        input_psbt,
        output_psbt,
    )
}

fn case_taproot_input_script_spend() -> Value {
    let secp = Secp256k1::new();
    let kp = keypair(0x45);
    let (xonly, _parity) = XOnlyPublicKey::from_keypair(&kp);

    let schnorr = secp.sign_schnorr_no_aux_rand(&Message::from_digest([0x88; 32]), &kp);
    let tap_sig = TaprootSignature { signature: schnorr, sighash_type: TapSighashType::Default };

    let script_a = make_script(0x51);
    let script_b = make_script(0x52);
    let builder =
        TaprootBuilder::new().add_leaf(1, script_a.clone()).unwrap().add_leaf(1, script_b).unwrap();
    let spend_info = builder.finalize(&secp, xonly).expect("complete taptree");
    let control_block = spend_info
        .control_block(&(script_a.clone(), LeafVersion::TapScript))
        .expect("leaf is in tree");
    let leaf_hash = TapLeafHash::from_script(&script_a, LeafVersion::TapScript);

    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/4".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v0_psbt();
    let mut output = base_v0_psbt();

    for psbt in [&mut input, &mut output] {
        let i = &mut psbt.inputs[0];
        i.tap_script_sigs.insert((xonly, leaf_hash), tap_sig);
        i.tap_scripts.insert(control_block.clone(), (script_a.clone(), LeafVersion::TapScript));
    }

    let i = &mut input.inputs[0];
    i.tap_internal_key = Some(xonly);
    i.tap_merkle_root = Some(TapNodeHash::from_byte_array([0xee; 32]));
    i.tap_key_origins.insert(xonly, (vec![leaf_hash], (fp, path)));

    case_psbt_v0(
        "Taproot script-path input: internal key, merkle root, and key origins stripped; tap_script_sigs and tap_scripts preserved",
        input,
        output,
    )
}

fn case_taproot_output_key_spend() -> Value {
    let kp = keypair(0x46);
    let (xonly, _parity) = XOnlyPublicKey::from_keypair(&kp);

    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/5".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v0_psbt();
    let output = base_v0_psbt();

    let o = &mut input.outputs[0];
    o.tap_internal_key = Some(xonly);
    o.tap_key_origins.insert(xonly, (vec![], (fp, path)));

    case_psbt_v0("Taproot key-path output: internal key and key origins stripped", input, output)
}

fn case_taproot_output_script_spend() -> Value {
    let kp = keypair(0x47);
    let (xonly, _parity) = XOnlyPublicKey::from_keypair(&kp);

    let script = make_script(0x51);
    let builder = TaprootBuilder::new().add_leaf(0, script.clone()).unwrap();
    let tree = TapTree::try_from(builder).expect("single-leaf tree is complete");
    let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);

    let xpub = Xpub::from_str(TEST_XPUB).unwrap();
    let path = "m/6".into_derivation_path().unwrap();
    let fp = xpub.fingerprint();

    let mut input = base_v0_psbt();
    let output = base_v0_psbt();

    let o = &mut input.outputs[0];
    o.tap_tree = Some(tree);
    o.tap_key_origins.insert(xonly, (vec![leaf_hash], (fp, path)));

    case_psbt_v0("Taproot script-path output: tap tree and key origins stripped", input, output)
}

fn case_musig2_input_fields() -> Value {
    // BIP-373 defines MuSig2 input field types 0x1a, 0x1b, 0x1c. They are
    // not natively decoded by this crate, so they live in the `unknown`
    // map. The scrubber must strip them along with every other unknown.
    let mut input = base_v0_psbt();
    let output = base_v0_psbt();

    let agg_pk = [0x02u8; 33];
    let participant_pk = [0x03u8; 33];
    let pub_nonce = [0xaau8; 66];
    let partial_sig = [0xbbu8; 32];

    let i = &mut input.inputs[0];
    i.unknown
        .insert(v0_raw::Key { type_value: 0x1a, key: agg_pk.to_vec() }, participant_pk.to_vec());
    i.unknown.insert(v0_raw::Key { type_value: 0x1b, key: agg_pk.to_vec() }, pub_nonce.to_vec());
    i.unknown.insert(v0_raw::Key { type_value: 0x1c, key: agg_pk.to_vec() }, partial_sig.to_vec());

    case_psbt_v0("MuSig2 (BIP-373) input fields stripped as unknowns", input, output)
}

fn case_proprietary_fields() -> Value {
    let mut input = base_v0_psbt();
    let output = base_v0_psbt();

    let prop =
        v0_raw::ProprietaryKey { prefix: b"TEST".to_vec(), subtype: 1u64, key: b"abc".to_vec() };

    input.proprietary.insert(prop.clone(), b"global-value".to_vec());
    input.inputs[0].proprietary.insert(prop.clone(), b"input-value".to_vec());
    input.outputs[0].proprietary.insert(prop, b"output-value".to_vec());

    case_psbt_v0("Proprietary fields stripped on global, input, and output maps", input, output)
}

fn case_unknown_fields() -> Value {
    let mut input = base_v0_psbt();
    let output = base_v0_psbt();

    let global_key = v0_raw::Key { type_value: 0xf0, key: b"global".to_vec() };
    let input_key = v0_raw::Key { type_value: 0xf1, key: b"input".to_vec() };
    let output_key = v0_raw::Key { type_value: 0xf2, key: b"output".to_vec() };

    input.unknown.insert(global_key, b"global-unknown".to_vec());
    input.inputs[0].unknown.insert(input_key, b"input-unknown".to_vec());
    input.outputs[0].unknown.insert(output_key, b"output-unknown".to_vec());

    case_psbt_v0("Unknown fields stripped on global, input, and output maps", input, output)
}

/// Bumped whenever the shape of the vector file changes (new top-level fields,
/// renamed case keys, etc). The runner reads it for forward-compatibility.
const VECTORS_VERSION: &str = "1.0";

/// Human-readable description for the file header.
const VECTORS_DESCRIPTION: &str =
    "PSBT Scrubber test vectors. Each case provides an input PSBT and the \
     expected PSBT after running it through psbt_v2::v0::Scrubber (version 0 \
     cases) or psbt_v2::v2::Scrubber (version 2 cases).";

/// Top-level shape of `tests/data/psbt-scrub.json`. Defined as a struct so
/// the header fields serialise in declaration order rather than
/// alphabetically.
#[derive(Serialize)]
struct TestFile<'a> {
    description: &'a str,
    version: &'a str,
    cases: Vec<Value>,
}

fn main() {
    let cases: Vec<Value> = vec![
        // v0 (BIP-174) cases — exercise psbt_v2::v0::Scrubber.
        case_bip174_global_xpubs(),
        case_bip174_input_fields(),
        case_bip174_output_fields(),
        case_taproot_input_key_spend(),
        case_taproot_input_script_spend(),
        case_taproot_output_key_spend(),
        case_taproot_output_script_spend(),
        case_musig2_input_fields(),
        case_proprietary_fields(),
        case_unknown_fields(),
        // v2 (BIP-370 / BIP-375) cases — exercise psbt_v2::v2::Scrubber.
        case_bip370_global_xpubs(),
        #[cfg(feature = "silent-payments")]
        case_silent_payment_global_fields(),
        #[cfg(feature = "silent-payments")]
        case_silent_payment_input_fields(),
        #[cfg(feature = "silent-payments")]
        case_silent_payment_output_fields(),
    ];

    let file = TestFile { description: VECTORS_DESCRIPTION, version: VECTORS_VERSION, cases };

    println!("{}", serde_json::to_string_pretty(&file).expect("test vectors serialise as JSON"));
}
