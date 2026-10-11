//! Receipt handling: seal ontology events as `lucidota-receipt/1` envelopes
//! (reused from the proof ledger — never reinvented), and verify chains.
//!
//! Two verification modes, mirroring the envelope spec's own tiered model:
//! - **Authority mode** (`verify_chain_authenticated`): full `verify_chain_with`
//!   from the proof ledger — sig authenticity included. Needs the HMAC key.
//! - **Third-party mode** (`verify_chain_integrity`): keyless. Checks version,
//!   status vocabulary, field presence, payload_hash binding, seal
//!   recomputation, and prev_hash linkage — everything a stranger can check
//!   without the authority's HMAC key. Tampering is detected exactly like in
//!   authority mode; only *attribution* ("sealed by this key") is unavailable.

use serde_json::{Map, Value};

use crate::Error;
use pl::{canon, envelope};

pub const GENESIS: &str = "GENESIS";

/// Seal one ontology lifecycle event. Thin wrapper over the envelope
/// reference implementation: the envelope is minted exactly as `pl` mints it.
#[allow(clippy::too_many_arguments)]
pub fn seal_event(
    key: &[u8],
    actor: &str,
    claim_id: &str,
    status: &str,
    payload: Map<String, Value>,
    prev_hash: &str,
    ts: &str,
) -> Result<Map<String, Value>, Error> {
    envelope::wrap_with(key, actor, claim_id, status, payload, prev_hash, ts)
        .map_err(Error::Receipt)
}

/// Authority-side chain verification: authenticity + integrity + linkage.
/// Reuses the proof ledger's `verify_chain_with` verbatim.
pub fn verify_chain_authenticated(
    key: &[u8],
    receipts: &[Map<String, Value>],
) -> Result<(), Error> {
    envelope::verify_chain_with(key, receipts).map_err(Error::Receipt)
}

/// Third-party chain verification: everything checkable without the
/// authority's HMAC key. Mirrors the integrity half of `envelope::verify_with`
/// plus the linkage half of `verify_chain_with`; the sig-authenticity half is
/// structurally unavailable keyless and is reported as not-checked by the
/// bundle verifier (tier T3), never silently passed.
pub fn verify_chain_integrity(receipts: &[Map<String, Value>]) -> Result<(), Error> {
    let mut prev = GENESIS.to_string();
    for (i, env) in receipts.iter().enumerate() {
        let ctx = format!("receipt {}", i);
        let get = |k: &str| {
            env.get(k)
                .ok_or_else(|| Error::Receipt(format!("{}: missing field {:?}", ctx, k)))
        };
        let get_str = |k: &str| {
            get(k)?
                .as_str()
                .ok_or_else(|| Error::Receipt(format!("{}: field {:?} must be a string", ctx, k)))
                .map(String::from)
        };
        // Version gate: only lucidota-receipt/1 is portable.
        if get("env")?.as_str() != Some("lucidota-receipt/1") {
            return Err(Error::Receipt(format!(
                "{}: unsupported env version {:?}",
                ctx,
                get("env")?
            )));
        }
        let status = get_str("status")?;
        if !["claimed", "established", "authorized"].contains(&status.as_str()) {
            return Err(Error::Receipt(format!("{}: bad status {:?}", ctx, status)));
        }
        let actor = get_str("actor")?;
        let claim_id = get_str("claim_id")?;
        if !envelope::has_visible_identity(&actor) {
            return Err(Error::Receipt(format!("{}: actor without visible identity", ctx)));
        }
        if !envelope::has_visible_identity(&claim_id) {
            return Err(Error::Receipt(format!(
                "{}: claim_id without visible identity",
                ctx
            )));
        }
        let _ts = get_str("ts")?; // opaque at this layer, presence required
        // Payload binding: recompute payload_hash over canonical payload.
        let payload = get("payload")?
            .as_object()
            .ok_or_else(|| Error::Receipt(format!("{}: payload must be an object", ctx)))?
            .clone();
        let expect_hash = canon::hash_record(&Value::Object(payload)).map_err(Error::Receipt)?;
        let got_hash = get_str("payload_hash")?;
        if expect_hash != got_hash {
            return Err(Error::Receipt(format!(
                "{}: payload_hash mismatch — payload tampered",
                ctx
            )));
        }
        // Seal binding: recompute over canonical envelope minus seal.
        let mut no_seal = env.clone();
        no_seal.remove("seal");
        let expect_seal =
            canon::hash_record(&Value::Object(no_seal)).map_err(Error::Receipt)?;
        let got_seal = get_str("seal")?;
        if expect_seal != got_seal {
            return Err(Error::Receipt(format!(
                "{}: seal mismatch — envelope tampered",
                ctx
            )));
        }
        // Chain linkage.
        let ph = get_str("prev_hash")?;
        if ph != prev {
            return Err(Error::Receipt(format!(
                "{}: chain break — prev_hash {:?} != {:?}",
                ctx, ph, prev
            )));
        }
        prev = got_seal;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_KEY: [u8; 32] = [0x5a; 32];
    const WRONG_KEY: [u8; 32] = [0xa5; 32];

    fn payload(event: &str) -> Map<String, Value> {
        json!({"event": event, "ontology_hash": "abc"})
            .as_object()
            .unwrap()
            .clone()
    }

    fn chain() -> Vec<Map<String, Value>> {
        let r0 = seal_event(&TEST_KEY, "luci", "onto.build", "established", payload("ontology_built"), GENESIS, "2026-10-11T00:00:00Z").unwrap();
        let s0 = r0["seal"].as_str().unwrap().to_string();
        let r1 = seal_event(&TEST_KEY, "luci", "onto.export", "established", payload("bundle_exported"), &s0, "2026-10-11T00:00:01Z").unwrap();
        vec![r0, r1]
    }

    #[test]
    fn integrity_chain_passes() {
        verify_chain_integrity(&chain()).unwrap();
    }

    #[test]
    fn authenticated_chain_passes() {
        verify_chain_authenticated(&TEST_KEY, &chain()).unwrap();
    }

    #[test]
    fn wrong_key_rejected_authority() {
        assert!(verify_chain_authenticated(&WRONG_KEY, &chain()).is_err());
    }

    #[test]
    fn tampered_payload_detected() {
        let mut c = chain();
        c[1].get_mut("payload").unwrap().as_object_mut().unwrap()
            .insert("event".into(), json!("forged"));
        assert!(verify_chain_integrity(&c).is_err());
        assert!(verify_chain_authenticated(&TEST_KEY, &c).is_err());
    }

    #[test]
    fn spliced_chain_detected() {
        let c = chain();
        let spliced = vec![c[1].clone()]; // dropped genesis member
        assert!(verify_chain_integrity(&spliced).is_err());
    }

    #[test]
    fn forged_seal_detected() {
        let mut c = chain();
        c[0].insert("seal".into(), json!("0".repeat(64)));
        assert!(verify_chain_integrity(&c).is_err());
    }
}
