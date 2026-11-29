//! The portable bundle (`open-ontology-bundle/1`).
//!
//! One JSON object: bundle meta + ontology + hash-chained receipts, all bound
//! under a single Ed25519 signature whose public key rides in the bundle.
//! Verification is tiered (SPEC §4.2) so a third party gets an honest,
//! per-tier verdict instead of a single pass/fail.
//!
//! TRUST ANCHOR: the embedded `signer_pubkey` proves only self-consistency.
//! A *provenance* verdict requires the caller to pin the expected signer
//! (`verify_bundle`'s `signer_pin`): the embedded key is compared against
//! the pin, never used as the pin. Without a pin — or with zero receipts —
//! the report's `provenance` tier fails and `overall` is false.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::keys;
use crate::ontology::{self, Ontology};
use crate::receipts;
use crate::Error;
use ed25519_dalek::SigningKey;
use pl::canon;

pub const FORMAT: &str = "open-ontology-bundle/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMeta {
    pub bundle_id: String,
    pub created: String,
    pub authority: String,
}

/// Build the unsigned bundle object (canonicalizable). `bundle_sig` is
/// absent until `sign_bundle` adds it.
pub fn build_unsigned(
    meta: &BundleMeta,
    onto: &Ontology,
    receipts: &[Map<String, Value>],
) -> Result<Value, Error> {
    Ok(json!({
        "format": FORMAT,
        "bundle": {
            "bundle_id": meta.bundle_id,
            "created": meta.created,
            "authority": meta.authority,
        },
        "ontology": serde_json::to_value(onto)?,
        "receipts": receipts,
        "signer_pubkey": "",
    }))
}

/// Canonical bytes covered by the bundle signature: everything except
/// `bundle_sig` (signer_pubkey IS included — the key is bound to the bundle).
pub fn signing_bytes(unsigned: &Value) -> Result<String, Error> {
    let mut v = unsigned.clone();
    if let Some(obj) = v.as_object_mut() {
        obj.remove("bundle_sig");
    }
    canon::canonical(&v).map_err(Error::Bundle)
}

/// Sign an unsigned bundle. `signer_pubkey` is filled from the signing key
/// when absent/empty (derived, so it cannot be wrong); a present-but-wrong
/// pubkey is a hard error.
pub fn sign_bundle(unsigned: &Value, sk: &SigningKey) -> Result<Value, Error> {
    let vk = sk.verifying_key();
    let vk_bytes = vk.as_bytes();
    let derived = {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &x in vk_bytes {
            s.push(H[(x >> 4) as usize] as char);
            s.push(H[(x & 0x0F) as usize] as char);
        }
        s
    };
    let mut signed = unsigned.clone();
    {
        let obj = signed
            .as_object_mut()
            .ok_or_else(|| Error::Bundle("bundle is not an object".into()))?;
        match obj.get("signer_pubkey").and_then(|p| p.as_str()) {
            Some(p) if !p.is_empty() && p != derived => {
                return Err(Error::Bundle(
                    "signer_pubkey does not match the signing key — refusing to sign".into(),
                ))
            }
            _ => {
                obj.insert("signer_pubkey".into(), json!(derived));
            }
        }
    } // mutable borrow of `signed` ends here
    let bytes = signing_bytes(&signed)?;
    signed
        .as_object_mut()
        .unwrap()
        .insert("bundle_sig".into(), json!(keys::sign_to_string(sk, bytes.as_bytes())));
    Ok(signed)
}

/// Per-tier verification report. `overall` is true only if every applicable
/// tier passed; `authority_auth` is None when no HMAC key was supplied
/// (reported as NOT CHECKED, never silently passed).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub overall: bool,
    pub authenticity: TierResult,
    pub chain_integrity: TierResult,
    pub ontology_binding: TierResult,
    pub authority_auth: Option<TierResult>,
    pub ontology_validity: TierResult,
    /// Provenance: signer matches a caller-supplied pin AND a non-empty
    /// receipt history binds the ontology. Kept separate from
    /// `authenticity` (self-consistency) so an unanchored or empty
    /// bundle can never fold into `overall: true`.
    pub provenance: TierResult,
}

#[derive(Debug, Clone, Serialize)]
pub struct TierResult {
    pub pass: bool,
    pub detail: String,
}

fn tier(pass: bool, detail: impl Into<String>) -> TierResult {
    TierResult { pass, detail: detail.into() }
}

/// Third-party offline verification (SPEC §4.2). `seal_key`, when `Some`,
/// additionally runs tier T3 (per-envelope HS256 authenticity); when `None`,
/// T3 is reported as not-checked. `signer_pin`, when `Some`, is the
/// caller-pinned expected signer pubkey (hex): the bundle's embedded
/// `signer_pubkey` must equal it or T1 fails. When `None`, T1 proves
/// self-consistency only and the `provenance` tier fails — an unanchored
/// bundle never reaches `overall: true`.
pub fn verify_bundle(bundle: &Value, seal_key: Option<&[u8]>, signer_pin: Option<&str>) -> VerifyReport {
    let fail = |t1: TierResult, t2: TierResult, t3: TierResult, t4: TierResult, auth: Option<TierResult>| VerifyReport {
        overall: false,
        authenticity: t1,
        chain_integrity: t2,
        ontology_binding: t3,
        authority_auth: auth,
        ontology_validity: t4,
        provenance: tier(false, "not proven (verification failed before provenance could be established)"),
    };

    // --- shape gate ---
    if bundle.get("format").and_then(|f| f.as_str()) != Some(FORMAT) {
        return fail(
            tier(false, "bundle format is not open-ontology-bundle/1"),
            tier(false, "not evaluated (shape gate failed)"),
            tier(false, "not evaluated (shape gate failed)"),
            tier(false, "not evaluated (shape gate failed)"),
            None,
        );
    }

    // --- T1: bundle signature (checked against the pin when supplied) ---
    let t1 = (|| -> Result<String, Error> {
        let pubkey_hex = bundle
            .get("signer_pubkey")
            .and_then(|p| p.as_str())
            .ok_or_else(|| Error::Bundle("missing signer_pubkey".into()))?;
        let sig_str = bundle
            .get("bundle_sig")
            .and_then(|s| s.as_str())
            .ok_or_else(|| Error::Bundle("missing bundle_sig — rejected, not downgraded".into()))?;
        let vk = keys::parse_pubkey(pubkey_hex)?;
        if let Some(pin_hex) = signer_pin {
            let pin = keys::parse_pubkey(pin_hex)
                .map_err(|e| Error::Bundle(format!("caller-supplied signer pin is not a valid pubkey: {}", e)))?;
            if pin.as_bytes() != vk.as_bytes() {
                return Err(Error::Bundle(
                    "signer_pubkey does not match the caller-supplied pin — the embedded key is never its own anchor".into(),
                ));
            }
        }
        let sig = keys::parse_sig(sig_str)?;
        let bytes = signing_bytes(bundle)?;
        keys::verify_sig(&vk, &sig, bytes.as_bytes())?;
        let base = format!("Ed25519 signature valid (pubkey {}…)", &pubkey_hex[..16.min(pubkey_hex.len())]);
        Ok(match signer_pin {
            Some(_) => format!("{} — matches the caller-supplied pin", base),
            None => format!("{} — SELF-CONSISTENCY ONLY (no signer pin supplied)", base),
        })
    })();
    let t1 = match t1 {
        Ok(d) => tier(true, d),
        Err(e) => {
            // T1 failure is terminal: nothing else can be trusted.
            return fail(
                tier(false, format!("T1 FAILED: {}", e)),
                tier(false, "not evaluated (T1 failed)"),
                tier(false, "not evaluated (T1 failed)"),
                tier(false, "not evaluated (T1 failed)"),
                None,
            );
        }
    };

    // --- T2: chain integrity (keyless) ---
    let receipts: Vec<Map<String, Value>> = bundle
        .get("receipts")
        .and_then(|r| r.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_object().cloned())
                .collect()
        })
        .unwrap_or_default();
    // receipts must be an array of objects — a non-array is a shape failure.
    let t2 = if bundle.get("receipts").and_then(|r| r.as_array()).is_none() {
        tier(false, "receipts is not an array".to_string())
    } else {
        match receipts::verify_chain_integrity(&receipts) {
            Ok(()) => tier(true, format!("{} receipt(s): seals, payload bindings, linkage OK", receipts.len())),
            Err(e) => tier(false, format!("T2 FAILED: {}", e)),
        }
    };

    // --- ontology binding: first receipt's ontology_hash == canonical ontology ---
    let t3 = (|| -> Result<TierResult, Error> {
        let onto_v = bundle
            .get("ontology")
            .ok_or_else(|| Error::Bundle("missing ontology".into()))?;
        let onto: Ontology = serde_json::from_value(onto_v.clone())
            .map_err(|e| Error::Bundle(format!("ontology shape error: {}", e)))?;
        let expect = ontology::ontology_hash(&onto)?;
        let first = receipts.first().ok_or_else(|| Error::Bundle(
            "empty receipt chain — nothing binds the ontology to a proof history (not proven)".into()
        ))?;
        let got = first
            .get("payload").and_then(|p| p.get("ontology_hash")).and_then(|h| h.as_str())
            .ok_or_else(|| Error::Bundle("first receipt carries no ontology_hash".into()))?;
        if got == expect {
            Ok(tier(true, format!("ontology_hash {}… binds history to data", &expect[..16.min(expect.len())])))
        } else {
            Ok(tier(false, format!("T3 FAILED: ontology_hash mismatch — ontology does not match its proof history")))
        }
    })();
    let t3 = match t3 {
        Ok(t) => t,
        // Zero receipts is NOT a pass on any tier: an empty chain binds
        // nothing, so ontology binding fails as not-proven. (Previously
        // this converted to tier(true) — "(unproven, still portable)" —
        // letting a zero-receipt bundle reach overall:true.)
        Err(Error::Bundle(m)) if m.contains("empty receipt chain") => tier(false, m),
        Err(e) => tier(false, format!("T3 FAILED: {}", e)),
    };

    // --- T4: ontology validity (semantic) ---
    let t4 = (|| -> Result<TierResult, Error> {
        let onto_v = bundle
            .get("ontology")
            .ok_or_else(|| Error::Bundle("missing ontology".into()))?;
        let onto: Ontology = ontology::parse_spec(&serde_json::to_string(onto_v)?)
            .map_err(|e| Error::Bundle(format!("ontology parse: {}", e)))?;
        match ontology::validate(&onto) {
            Ok(()) => Ok(tier(true, format!("well-formed: {} node(s), {} edge(s), {} constraint(s)",
                onto.nodes.len(), onto.edges.len(), onto.constraints.len()))),
            Err(errs) => Ok(tier(false, format!("T4 FAILED: {} violation(s): {}", errs.len(), errs.join("; ")))),
        }
    })();
    let t4 = match t4 {
        Ok(t) => t,
        Err(e) => tier(false, format!("T4 FAILED: {}", e)),
    };

    // --- T3 (authority authenticity): only with the HMAC key ---
    let auth = seal_key.map(|k| match receipts::verify_chain_authenticated(k, &receipts) {
        Ok(()) => tier(true, "per-envelope HS256 sigs authenticate under the supplied key".to_string()),
        Err(e) => tier(false, format!("authority authenticity FAILED: {}", e)),
    });

    // --- provenance: pinned signer + non-empty bound history ---
    // Separate from authenticity on purpose: T1 alone proves the bundle
    // is consistent with the key embedded in it. Provenance additionally
    // requires that key to be the caller's pin and the history non-empty.
    let provenance = if receipts.is_empty() {
        tier(false, "not proven: zero receipts — no proof history binds this ontology")
    } else if signer_pin.is_none() {
        tier(false, "not proven: no signer pin supplied — authenticity above is self-consistency only")
    } else {
        tier(true, format!(
            "signer matches the caller-supplied pin; {} receipt(s) bind the ontology to a proof history",
            receipts.len()
        ))
    };

    let overall = t1.pass && t2.pass && t3.pass && t4.pass && provenance.pass
        && auth.as_ref().map(|a| a.pass).unwrap_or(true);
    VerifyReport { overall, authenticity: t1, chain_integrity: t2, ontology_binding: t3, authority_auth: auth, ontology_validity: t4, provenance }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_bytes_excludes_sig() {
        let v = json!({"a": 1, "bundle_sig": "ED25519:xx"});
        let bytes = signing_bytes(&v).unwrap();
        assert_eq!(bytes, r#"{"a":1}"#);
    }
}
