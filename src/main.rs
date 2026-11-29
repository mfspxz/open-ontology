//! `oo` — the open-ontology reference CLI.
//!
//! ```text
//! oo keygen --out <seed-file>
//! oo build  --spec <ontology.json> --seal-key <hex-file> --actor <actor> --out <unsigned.json>
//! oo sign   --bundle <unsigned.json> --key <seed-file> --out <bundle.json>
//! oo verify <bundle.json> [--seal-key <hex-file>]
//! ```
//!
//! Trust boundaries: `build` seals receipts inside the authority's custody
//! (HMAC key); `sign` binds the bundle under Ed25519; `verify` needs no keys
//! at all — it is the third-party path.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Map, Value};

use open_ontology::{bundle, keys, ontology, receipts, utc_now_rfc3339, Error};

#[derive(Parser)]
#[command(name = "oo", about = "open-ontology reference implementation")]
struct Cli {
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Generate an Ed25519 bundle-signing keypair (seed file, mode 600).
    Keygen { #[arg(long)] out: String },
    /// Build + validate an ontology, seal its receipts, write unsigned bundle.
    Build {
        #[arg(long)] spec: String,
        #[arg(long)] seal_key: String,
        #[arg(long, default_value = "luci")] actor: String,
        #[arg(long)] out: String,
    },
    /// Ed25519-sign an unsigned bundle (fills signer_pubkey from the key).
    Sign {
        #[arg(long)] bundle: String,
        #[arg(long)] key: String,
        #[arg(long)] out: String,
    },
    /// Third-party offline verification: tiered report, exit 0 iff all pass.
    /// Without `--signer-pin` the provenance tier fails by design: the
    /// bundle's embedded key proves self-consistency only.
    Verify {
        bundle: String,
        #[arg(long)] seal_key: Option<String>,
        /// Expected signer pubkey (hex) pinned out-of-band.
        #[arg(long)] signer_pin: Option<String>,
    },
}

fn read_hex_key(path: &str) -> Result<Vec<u8>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading key file {}", path))?;
    let raw = raw.trim();
    if raw.len() != 64 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("key file {} must hold 32 bytes hex-encoded (64 chars)", path);
    }
    Ok((0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect())
}

fn build_op(spec: &str, seal_key: &str, actor: &str, out: &str) -> Result<()> {
    let key = read_hex_key(seal_key)?;
    let doc = std::fs::read_to_string(spec).with_context(|| format!("reading {}", spec))?;
    let onto = ontology::parse_spec(&doc).map_err(|e| anyhow::anyhow!("{}", e))?;
    if let Err(violations) = ontology::validate(&onto) {
        // Fail closed, but the failure is sealed as history (falsification):
        // a `constraint_violated` (claimed) receipt proves the attempt.
        let mut payload = Map::new();
        payload.insert("event".into(), json!("constraint_violated"));
        payload.insert(
            "ontology_hash".into(),
            json!(ontology::ontology_hash(&onto).map_err(|e| anyhow::anyhow!("{}", e))?),
        );
        payload.insert("violations".into(), json!(violations.clone()));
        let r = receipts::seal_event(
            &key, actor, "onto.build", "claimed", payload, receipts::GENESIS,
            &utc_now_rfc3339(),
        )
        .map_err(|e| anyhow::anyhow!("{}", e))?;
        let sidecar = format!("{}.violated.json", out);
        std::fs::write(&sidecar, serde_json::to_string_pretty(&r)?)?;
        anyhow::bail!(
            "ontology invalid ({} violation(s)); no bundle written. Falsification receipt sealed to {}",
            violations.len(),
            sidecar
        );
    }

    let o_hash = ontology::ontology_hash(&onto).map_err(|e| anyhow::anyhow!("{}", e))?;
    let bundle_id = format!("oo-{}", keys::random_hex(6).map_err(|e| anyhow::anyhow!("{}", e))?);
    let ts = utc_now_rfc3339();

    let mut p0 = Map::new();
    p0.insert("event".into(), json!("ontology_built"));
    p0.insert("ontology_hash".into(), json!(o_hash));
    p0.insert("node_count".into(), json!(onto.nodes.len()));
    p0.insert("edge_count".into(), json!(onto.edges.len()));
    p0.insert(
        "type_count".into(),
        json!(onto.types.node_types.len() + onto.types.edge_types.len()),
    );
    p0.insert("name".into(), json!(onto.name));
    p0.insert("version".into(), json!(onto.version));
    let r0 = receipts::seal_event(&key, actor, "onto.build", "established", p0, receipts::GENESIS, &ts)
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    let seal0 = r0["seal"].as_str().unwrap().to_string();

    let mut p1 = Map::new();
    p1.insert("event".into(), json!("bundle_exported"));
    p1.insert("ontology_hash".into(), json!(o_hash));
    p1.insert("bundle_id".into(), json!(bundle_id));
    p1.insert("receipt_count".into(), json!(2));
    let r1 = receipts::seal_event(&key, actor, "onto.export", "established", p1, &seal0, &ts)
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let meta = bundle::BundleMeta { bundle_id, created: ts, authority: actor.into() };
    let unsigned = bundle::build_unsigned(&meta, &onto, &[r0, r1])
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    let canon = pl::canon::canonical(&unsigned).map_err(Error::Bundle).map_err(|e| anyhow::anyhow!("{}", e))?;
    std::fs::write(out, canon)?;
    println!("built unsigned bundle -> {}", out);
    Ok(())
}

fn print_report(rep: &bundle::VerifyReport) {
    let show = |name: &str, t: &bundle::TierResult| {
        println!("[{}] {}: {}", if t.pass { "PASS" } else { "FAIL" }, name, t.detail);
    };
    show("T1 authenticity      ", &rep.authenticity);
    show("T2 chain integrity   ", &rep.chain_integrity);
    show("T3 ontology binding  ", &rep.ontology_binding);
    match &rep.authority_auth {
        Some(t) => show("T3b authority auth   ", t),
        None => println!("[SKIP] T3b authority auth: no HMAC key supplied — integrity-only tier"),
    }
    show("T4 ontology validity ", &rep.ontology_validity);
    show("provenance           ", &rep.provenance);
    println!("overall: {}", if rep.overall { "PASS" } else { "FAIL" });
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.op {
        Op::Keygen { out } => {
            let (seed, pubkey) = keys::generate().map_err(|e| anyhow::anyhow!("{}", e))?;
            keys::write_seed_file(&out, &seed).map_err(|e| anyhow::anyhow!("{}", e))?;
            println!("seed -> {} (mode 600)\npubkey: {}", out, pubkey);
        }
        Op::Build { spec, seal_key, actor, out } => {
            build_op(&spec, &seal_key, &actor, &out)?;
        }
        Op::Sign { bundle, key, out } => {
            let doc = std::fs::read_to_string(&bundle).with_context(|| format!("reading {}", bundle))?;
            let unsigned: Value = serde_json::from_str(&doc)?;
            let sk = keys::load_signing_key(&key).map_err(|e| anyhow::anyhow!("{}", e))?;
            let signed = bundle::sign_bundle(&unsigned, &sk).map_err(|e| anyhow::anyhow!("{}", e))?;
            let canon = pl::canon::canonical(&signed).map_err(Error::Bundle).map_err(|e| anyhow::anyhow!("{}", e))?;
            std::fs::write(&out, canon)?;
            println!("signed bundle -> {}", out);
        }
        Op::Verify { bundle, seal_key, signer_pin } => {
            let doc = std::fs::read_to_string(&bundle).with_context(|| format!("reading {}", bundle))?;
            let v: Value = serde_json::from_str(&doc)?;
            let key = seal_key.map(|p| read_hex_key(&p)).transpose()?;
            let rep = bundle::verify_bundle(&v, key.as_deref(), signer_pin.as_deref());
            print_report(&rep);
            if !rep.overall {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}
