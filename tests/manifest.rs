//! Organelle manifest pair validates via organelle-manifest::validate_manifest_json
//! (ORGANELLE-MIGRATION-STANDARD v1, host-registration bar #1).

#[test]
fn manifest_validates() {
    let doc = std::fs::read_to_string("organelles/open-ontology.manifest.json").unwrap();
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    let m = organelle_manifest::validate_manifest_json(&v)
        .unwrap_or_else(|errs| panic!("manifest invalid: {:?}", errs));
    assert_eq!(m.name, "open-ontology");
    assert_eq!(m.codon, "oo");
    // Every Write/ExternalEffect contract carries a capability gate.
    for c in &m.contracts {
        let (mc, cap) = m.authority_for(&c.op);
        if mc != organelle_manifest::MutationClass::ReadOnly {
            assert!(
                cap.is_some(),
                "op {:?} is {:?} without a capability gate",
                c.op, mc
            );
        }
    }
    // Receipt policy is always content-addressed + sha256 + chained.
    assert!(m.receipt_policy.content_addressed);
    assert!(m.receipt_policy.chain);
}

#[test]
fn execution_companion_present() {
    let doc = std::fs::read_to_string("organelles/open-ontology.execution.json").unwrap();
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(v["organelle"], serde_json::json!("open-ontology"));
    assert_eq!(v["codon"], serde_json::json!("oo"));
    assert!(v["execution_personality"]["secret_policy"].is_string());
    assert!(v["resource_envelope"]["wall_time_per_call"].is_string());
    assert!(v["kill_semantics"]["policy"].is_string());
}
