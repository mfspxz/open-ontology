# open-ontology (WO-ONTO)

Open ontology + portable receipts — the reference implementation.

**The kill shot this answers** (lens3-adversarial.md, BUILD #1): vendor-locked
"sovereignty" is tenancy — customers think inside Palantir's ontology on
Palantir's terms. This crate is the artifact that breaks it: an ontology format
anyone can run, with hash-chained receipts any third party can verify. The day a
customer can take their ontology AND its proof history elsewhere, the
closed-ontology moat springs a leak.

## Docs

- **SPEC.md** — the format spec: `open-ontology/1` (nodes/edges/types/constraints),
  `open-ontology-bundle/1`, the Ed25519 bundle-signature layer, the four
  verification tiers, and the threat model.
- **The receipt envelope is reused, not reinvented**: every receipt is a
  `lucidota-receipt/1` envelope (`~/workspace/proof-ledger/RECEIPT-ENVELOPE.md`).
  The crate depends on the proof ledger's `pl` crate for `envelope` + `canon`.

## Quick start

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --offline

# 1. keygen (Ed25519 bundle-signing keypair; seed mode 600)
./target/debug/oo keygen --out /tmp/oo/seed.hex

# 2. build (validate spec, seal hash-chained receipts, unsigned bundle)
#    seal key = 32 bytes hex (test: printf '5a%.0s' {1..32} > seal.hex)
./target/debug/oo build --spec spec.json --seal-key seal.hex --actor luci --out unsigned.json

# 3. sign (Ed25519 over canonical bundle-minus-sig)
./target/debug/oo sign --bundle unsigned.json --key /tmp/oo/seed.hex --out bundle.json

# 4. verify — third party, offline, NO keys needed
./target/debug/oo verify bundle.json
# with the authority HMAC key: also checks per-envelope HS256 authenticity (T3b)
./target/debug/oo verify bundle.json --seal-key seal.hex
```

## Verification tiers (third party)

| tier | what | needs |
|---|---|---|
| T1 authenticity | Ed25519 `bundle_sig` over canonical bundle-minus-sig | nothing (pubkey in bundle) |
| T2 chain integrity | envelope version/status/fields, payload_hash, seal, prev_hash linkage | nothing |
| T3 ontology binding | first receipt's `ontology_hash` == canonical ontology | nothing |
| T3b authority auth | per-envelope HS256 sigs | authority HMAC key (else NOT CHECKED, never silently passed) |
| T4 ontology validity | types declared, endpoints conform, constraints hold | nothing |

## Tests

`cargo test --offline` — 33 tests: round-trip (build→export→verify),
tamper negatives (ontology, receipt payload, chain splice, forged sig,
swapped pubkey, stripped sig, wrong format), authority-side chain validation,
falsification receipt (`constraint_violated`), organelle manifest validation.

## Organelle

`organelles/open-ontology.manifest.json` + `open-ontology.execution.json`
(codon `oo`, Tier A native) per ORGANELLE-MIGRATION-STANDARD v1.

## Crypto

SHA-256 (FIPS 180-4) via `sha2`, Ed25519 via `ed25519-dalek`. No hand-rolled
crypto. OS RNG from `/dev/urandom` (linux-x86_64; recorded in the execution
manifest).
