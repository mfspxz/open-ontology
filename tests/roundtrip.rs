//! Acceptance tests (WO-ONTO):
//! round-trip build -> export -> third-party verify passes;
//! every tamper vector fails; receipt chain validates authority-side.

use serde_json::{json, Map, Value};

use open_ontology::{bundle, keys, ontology, receipts, utc_now_rfc3339};
use ed25519_dalek::SigningKey;

const SPEC: &str = r#"{
    "format": "open-ontology/1", "name": "shop", "version": "0.1.0",
    "types": {
        "node_types": {
            "Person":  {"required": ["name"], "optional": ["email"]},
            "Company": {"required": ["name"], "optional": []}
        },
        "edge_types": {
            "WorksFor": {"from": ["Person"], "to": ["Company"]},
            "Knows":    {"from": ["Person"], "to": ["Person"]}
        }
    },
    "nodes": [
        {"id": "n1", "type": "Person", "label": "Zack", "properties": {"name": "Zack", "email": "z@example.cc"}},
        {"id": "n2", "type": "Company", "label": "CuteCity", "properties": {"name": "CuteCity"}}
    ],
    "edges": [
        {"id": "e1", "type": "WorksFor", "from": "n1", "to": "n2", "properties": {}}
    ],
    "constraints": [
        {"kind": "unique", "node_type": "Person", "property": "email"},
        {"kind": "no_self_loop", "edge_type": "Knows"}
    ]
}"#;

const SEAL_KEY: [u8; 32] = [0x5a; 32]; // public test key (cf. pl envelope tests)
const WRONG_SEAL_KEY: [u8; 32] = [0xa5; 32];

fn test_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(b"open-ontology-test-seed-01234567");
    SigningKey::from_bytes(&seed)
}

fn pubkey_hex(sk: &SigningKey) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &x in sk.verifying_key().as_bytes() {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 0x0F) as usize] as char);
    }
    s
}

fn test_pubkey_hex() -> String {
    pubkey_hex(&test_signing_key())
}

fn attacker_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(b"attacker-seed-0123456789abcdef01");
    SigningKey::from_bytes(&seed)
}

/// Full pipeline in-memory: parse -> validate -> seal -> bundle -> sign.
fn signed_bundle() -> Value {
    let onto = ontology::parse_spec(SPEC).unwrap();
    ontology::validate(&onto).unwrap();
    let o_hash = ontology::ontology_hash(&onto).unwrap();
    let ts = utc_now_rfc3339();

    let mut p0 = Map::new();
    p0.insert("event".into(), json!("ontology_built"));
    p0.insert("ontology_hash".into(), json!(o_hash));
    p0.insert("node_count".into(), json!(2));
    p0.insert("edge_count".into(), json!(1));
    let r0 = receipts::seal_event(&SEAL_KEY, "luci", "onto.build", "established", p0, receipts::GENESIS, &ts).unwrap();
    let seal0 = r0["seal"].as_str().unwrap().to_string();

    let mut p1 = Map::new();
    p1.insert("event".into(), json!("bundle_exported"));
    p1.insert("ontology_hash".into(), json!(o_hash));
    p1.insert("bundle_id".into(), json!("oo-test"));
    let r1 = receipts::seal_event(&SEAL_KEY, "luci", "onto.export", "established", p1, &seal0, &ts).unwrap();

    let meta = bundle::BundleMeta {
        bundle_id: "oo-test".into(),
        created: ts,
        authority: "luci".into(),
    };
    let unsigned = bundle::build_unsigned(&meta, &onto, &[r0, r1]).unwrap();
    bundle::sign_bundle(&unsigned, &test_signing_key()).unwrap()
}

#[test]
fn round_trip_verify_passes() {
    let b = signed_bundle();
    // Third-party mode: no HMAC key, but the signer is pinned out-of-band.
    let rep = bundle::verify_bundle(&b, None, Some(&test_pubkey_hex()));
    assert!(rep.authenticity.pass, "T1: {}", rep.authenticity.detail);
    assert!(rep.chain_integrity.pass, "T2: {}", rep.chain_integrity.detail);
    assert!(rep.ontology_binding.pass, "T3: {}", rep.ontology_binding.detail);
    assert!(rep.authority_auth.is_none());
    assert!(rep.ontology_validity.pass, "T4: {}", rep.ontology_validity.detail);
    assert!(rep.provenance.pass, "provenance: {}", rep.provenance.detail);
    assert!(rep.overall);
}

#[test]
fn unpinned_verify_is_self_consistency_only() {
    // Regression (REP-20, anchor circularity): with no pin, T1 may pass
    // but provenance must fail and overall must be false — the embedded
    // key is never its own anchor.
    let b = signed_bundle();
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(rep.authenticity.pass, "T1 self-consistency: {}", rep.authenticity.detail);
    assert!(!rep.provenance.pass, "provenance must fail without a pin");
    assert!(!rep.overall);
}

#[test]
fn attacker_resigned_bundle_fails_pin() {
    // Regression (REP-20): an attacker mints their own keypair, fabricates
    // a bundle over the same ontology/receipts, and signs it. Against the
    // real pin it must fail T1; unpinned it is self-consistent only.
    let mut b = signed_bundle();
    let unsigned = {
        let mut u = b.clone();
        u.as_object_mut().unwrap().remove("bundle_sig");
        u["signer_pubkey"] = json!("");
        u
    };
    b = bundle::sign_bundle(&unsigned, &attacker_signing_key()).unwrap();

    let rep = bundle::verify_bundle(&b, None, Some(&test_pubkey_hex()));
    assert!(!rep.authenticity.pass, "T1 must reject a signer that is not the pin");
    assert!(!rep.overall);

    let rep = bundle::verify_bundle(&b, None, None);
    assert!(rep.authenticity.pass, "attacker's bundle is self-consistent");
    assert!(!rep.provenance.pass);
    assert!(!rep.overall);
}

#[test]
fn zero_receipt_bundle_is_not_proven() {
    // Regression (REP-20, empty-evidence pass): a well-formed, correctly
    // signed bundle with ZERO receipts used to reach overall:true via
    // the T3 "(unproven, still portable)" conversion. It must not.
    let onto = ontology::parse_spec(SPEC).unwrap();
    let meta = bundle::BundleMeta {
        bundle_id: "oo-empty".into(),
        created: utc_now_rfc3339(),
        authority: "luci".into(),
    };
    let unsigned = bundle::build_unsigned(&meta, &onto, &[]).unwrap();
    let b = bundle::sign_bundle(&unsigned, &test_signing_key()).unwrap();
    let rep = bundle::verify_bundle(&b, None, Some(&test_pubkey_hex()));
    assert!(rep.authenticity.pass, "T1: {}", rep.authenticity.detail);
    assert!(!rep.ontology_binding.pass, "empty chain binds nothing");
    assert!(!rep.provenance.pass, "zero receipts is not proven");
    assert!(!rep.overall);
}

#[test]
fn authority_tier_passes_with_key() {
    let b = signed_bundle();
    let rep = bundle::verify_bundle(&b, Some(&SEAL_KEY), Some(&test_pubkey_hex()));
    assert!(rep.authority_auth.as_ref().unwrap().pass);
    assert!(rep.overall);
}

#[test]
fn authority_tier_fails_wrong_key() {
    let b = signed_bundle();
    let rep = bundle::verify_bundle(&b, Some(&WRONG_SEAL_KEY), Some(&test_pubkey_hex()));
    assert!(!rep.authority_auth.as_ref().unwrap().pass);
    assert!(!rep.overall);
}

#[test]
fn tampered_ontology_fails() {
    let mut b = signed_bundle();
    b["ontology"]["nodes"][0]["label"] = json!("Mallory");
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(!rep.authenticity.pass, "T1 must catch ontology tampering");
    assert!(!rep.overall);
}

#[test]
fn tampered_receipt_payload_fails() {
    let mut b = signed_bundle();
    b["receipts"][1]["payload"]["event"] = json!("bundle_forged");
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(!rep.authenticity.pass, "T1 must catch receipt tampering");
    assert!(!rep.overall);
}

#[test]
fn spliced_chain_fails() {
    let mut b = signed_bundle();
    // Drop the genesis receipt; the export receipt's prev_hash dangles.
    let receipts = b["receipts"].as_array().unwrap();
    b["receipts"] = json!([receipts[1].clone()]);
    let rep = bundle::verify_bundle(&b, None, None);
    // Splice breaks the seal, so T1 fires first; re-sign won't help an
    // attacker who can't forge the envelope chain... verify integrity too.
    assert!(!rep.overall);
}

#[test]
fn forged_sig_fails() {
    let mut b = signed_bundle();
    // Attacker re-signs with their own key: verifies cryptographically,
    // but the pubkey changed — this is *their* bundle now, and T1 over
    // the ORIGINAL bytes fails. Simulate naive forgery: flip sig bytes.
    let sig = b["bundle_sig"].as_str().unwrap().to_string();
    let mut forged = sig.clone();
    forged.replace_range(8..10, "ff");
    b["bundle_sig"] = json!(forged);
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(!rep.authenticity.pass);
    assert!(!rep.overall);
}

#[test]
fn swapped_pubkey_no_resign_fails() {
    let mut b = signed_bundle();
    let (_, other_pub) = keys::generate().unwrap();
    b["signer_pubkey"] = json!(other_pub);
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(!rep.authenticity.pass);
    assert!(!rep.overall);
}

#[test]
fn stripped_sig_fails_closed() {
    let mut b = signed_bundle();
    b.as_object_mut().unwrap().remove("bundle_sig");
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(!rep.authenticity.pass, "missing sig must fail, not downgrade");
    assert!(!rep.overall);
}

#[test]
fn wrong_format_rejected() {
    let mut b = signed_bundle();
    b["format"] = json!("palantir/9");
    let rep = bundle::verify_bundle(&b, None, None);
    assert!(!rep.overall);
}

#[test]
fn chain_validates_authority_side() {
    let b = signed_bundle();
    let receipts: Vec<Map<String, Value>> = b["receipts"]
        .as_array().unwrap().iter()
        .map(|v| v.as_object().unwrap().clone()).collect();
    receipts::verify_chain_authenticated(&SEAL_KEY, &receipts).unwrap();
    receipts::verify_chain_integrity(&receipts).unwrap();
}

#[test]
fn envelope_vectors_still_verify() {
    // The envelopes we mint must verify under the proof ledger's own
    // reference verifier — reuse proven, not re-proven.
    let b = signed_bundle();
    let receipts: Vec<Map<String, Value>> = b["receipts"]
        .as_array().unwrap().iter()
        .map(|v| v.as_object().unwrap().clone()).collect();
    pl::envelope::verify_chain_with(&SEAL_KEY, &receipts).unwrap();
}

#[test]
fn violated_build_seals_falsification() {
    // A failing ontology seals a `constraint_violated` (claimed) receipt —
    // falsification is history too.
    let bad = SPEC.replace(r#""to": "n2""#, r#""to": "n1""#)
        .replace(r#"{"kind": "no_self_loop", "edge_type": "Knows"}"#,
                 r#"{"kind": "no_self_loop", "edge_type": "WorksFor"}"#);
    let onto = ontology::parse_spec(&bad).unwrap();
    let violations = ontology::validate(&onto).unwrap_err();
    assert!(!violations.is_empty());
    let mut payload = Map::new();
    payload.insert("event".into(), json!("constraint_violated"));
    payload.insert("ontology_hash".into(), json!(ontology::ontology_hash(&onto).unwrap()));
    payload.insert("violations".into(), json!(violations));
    let r = receipts::seal_event(
        &SEAL_KEY, "luci", "onto.build", "claimed",
        payload, receipts::GENESIS, &utc_now_rfc3339(),
    ).unwrap();
    // Even the falsification receipt verifies.
    pl::envelope::verify_with(&SEAL_KEY, &r).unwrap();
    assert_eq!(r["status"], json!("claimed"));
}
