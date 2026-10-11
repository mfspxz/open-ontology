# Open Ontology + Portable Receipts — SPEC v1 (`open-ontology/1`)

**Work order:** WO-ONTO. **Source:** `~/workspace/karp-analysis/lens3-adversarial.md` BUILD #1.
**Thesis:** vendor-locked "sovereignty" is tenancy. The artifact that breaks it is an
ontology format anyone can run, with hash-chained receipts any third party can verify —
without the sealing authority in the room. The day a customer can take their ontology
AND its proof history elsewhere, the closed-ontology moat springs a leak.

## 1. Scope and non-goals

- This spec defines (a) a portable ontology data format and (b) a portable bundle that
  carries an ontology plus its proof history.
- The receipt envelope is **reused, not reinvented**: every receipt is a
  `lucidota-receipt/1` envelope (`~/workspace/proof-ledger/RECEIPT-ENVELOPE.md`).
  New code MUST NOT invent a second envelope.
- Crypto: SHA-256 (FIPS 180-4) and Ed25519 only, via vetted libraries
  (`sha2`, `ed25519-dalek`). No hand-rolled crypto.
- Canonical JSON contract is the envelope's pinned contract (UTF-8 raw, keys sorted
  codepoint order, compact separators, no floats, integers i64) — implemented by
  `pl::canon::canonical` in the reference implementation.
- Non-goal: a query language, an inference engine, or a migration tool from
  proprietary ontologies. The bundle is the portability primitive; tooling grows on top.

## 2. The ontology format (`open-ontology/1`)

A single JSON object. All strings UTF-8. No floats. Integers within i64.

```json
{
  "format": "open-ontology/1",
  "name": "example-shop",
  "version": "0.1.0",
  "types": {
    "node_types": {
      "Person":  { "required": ["name"], "optional": ["email"] },
      "Company": { "required": ["name"], "optional": [] }
    },
    "edge_types": {
      "WorksFor": { "from": ["Person"], "to": ["Company"] },
      "Knows":    { "from": ["Person"], "to": ["Person"] }
    }
  },
  "nodes": [
    { "id": "n1", "type": "Person", "label": "Zack", "properties": { "name": "Zack" } }
  ],
  "edges": [
    { "id": "e1", "type": "WorksFor", "from": "n1", "to": "n2", "properties": {} }
  ],
  "constraints": [
    { "kind": "unique",        "node_type": "Person",  "property": "email" },
    { "kind": "no_self_loop", "edge_type": "Knows" }
  ]
}
```

### 2.1 Fields

| field | type | meaning |
|---|---|---|
| `format` | string | MUST be `"open-ontology/1"` — verifiers reject anything else |
| `name` | string | ontology name, non-empty, visible identity (no whitespace-only) |
| `version` | string | semver-ish label, opaque to verifiers |
| `types.node_types` | map | type name → `{required: [prop], optional: [prop]}` |
| `types.edge_types` | map | type name → `{from: [node-type], to: [node-type]}` (endpoint allowlists) |
| `nodes[]` | list | `{id, type, label, properties}` — `id` unique across nodes |
| `edges[]` | list | `{id, type, from, to, properties}` — `id` unique; `from`/`to` reference node ids |
| `constraints[]` | list | declarative integrity rules (see 2.3) |

### 2.2 Well-formedness (semantic validation)

A bundle verifier MUST check all of the following; any violation fails the bundle:

1. Every node's `type` is declared in `types.node_types`.
2. Every edge's `type` is declared in `types.edge_types`; `from`/`to` reference existing nodes.
3. Edge endpoints conform to the edge type's `from`/`to` allowlists.
4. Every node carries all its type's `required` properties (as JSON strings; presence is
   the check, emptiness is the ontology author's business).
5. All properties on a node are declared (required ∪ optional) — undeclared properties rejected.
6. Constraint checks (2.3) all pass.

### 2.3 Constraints

| kind | fields | meaning |
|---|---|---|
| `unique` | `node_type`, `property` | no two nodes of the type share the same property value |
| `no_self_loop` | `edge_type` | no edge of the type has `from == to` |

Unknown `kind` → verifier fails closed (reject). This keeps the constraint vocabulary
versioned by the format version, not by convention.

## 3. Receipts: proof history, portable

Every ontology lifecycle event is sealed as a `lucidota-receipt/1` envelope:

- `env`: `"lucidota-receipt/1"`
- `status`: `claimed` | `established` | `authorized` (envelope vocabulary; disjoint states)
- `payload`: bespoke per event, MUST include `event` and `ontology_hash`
  (sha256 over the canonical ontology object — binds the proof history to the data)
- `prev_hash`: chain linkage (`"GENESIS"` for the first receipt)
- `seal`: sha256 over the canonical envelope minus `seal`
- `sig`: `HS256:<hex>` authority MAC (per envelope spec; sign/verify live inside the
  authority's custody boundary)

Standard events:

| event | status | payload (beyond `event`, `ontology_hash`) |
|---|---|---|
| `ontology_built` | `established` | `node_count`, `edge_count`, `type_count`, `name`, `version` |
| `bundle_exported` | `established` | `bundle_id`, `bundle_hash` (sha256 over canonical unsigned bundle) |
| `constraint_violated` | `claimed` | `violations[]` (failed builds seal what failed — falsification is history too) |

The chain is ordered; `receipts[i].prev_hash == receipts[i-1].seal` (or `GENESIS` for i=0).
Receipt count MAY be zero (an ontology with no proof history is still portable; it is
just unproven — the verifier says so plainly).

## 4. The bundle (`open-ontology-bundle/1`)

The unit of portability. One JSON object, canonicalizable:

```json
{
  "format": "open-ontology-bundle/1",
  "bundle": {
    "bundle_id": "oo-20261011-a3f9",
    "created": "2026-10-11T05:00:00Z",
    "authority": "luci"
  },
  "ontology": { ... open-ontology/1 ... },
  "receipts": [ ... lucidota-receipt/1 envelopes ... ],
  "signer_pubkey": "<64 hex chars: Ed25519 public key>",
  "bundle_sig": "ED25519:<128 hex chars>"
}
```

### 4.1 The bundle signature (the "without us in the room" layer)

`bundle_sig` = Ed25519 signature over the canonical JSON of the bundle **minus**
`bundle_sig` (i.e. `{format, bundle, ontology, receipts, signer_pubkey}`), with
`signer_pubkey` included so the key is bound to what it signed.

Rationale (from the envelope spec's own open question): per-envelope `HS256` sigs
authenticate inside the authority's custody boundary — a third party across a trust
boundary cannot hold the HMAC key, so the envelope spec anticipates ed25519 "the day
signing and verifying split across trust boundaries". The bundle IS that day. The
bundle-level Ed25519 signature gives a third party **authenticity of the whole bundle**
— ontology plus every receipt seal — from a single public key embedded in the bundle.

This is an *extension* of the envelope, not a second envelope: envelopes are untouched;
the bundle binds their seals under one third-party-verifiable signature.

### 4.2 Verification tiers (third party, offline, no authority key)

A third-party verifier reports per tier; the bundle passes only if all applicable
tiers pass:

| tier | name | needs | checks |
|---|---|---|---|
| T1 | **authenticity** | nothing (pubkey in bundle) | Ed25519 `bundle_sig` verifies over canonical bundle-minus-sig |
| T2 | **chain integrity** | nothing | every envelope: version, status vocabulary, field presence, `payload_hash` binding, `seal` recomputation; `prev_hash` linkage; first receipt `ontology_built` payload's `ontology_hash` == sha256(canonical ontology) |
| T3 | **authority authenticity** | authority HMAC key | per-envelope `sig` (HS256) verifies — only when the key is supplied; otherwise reported as `NOT CHECKED — integrity-only tier` (same tiered model the envelope spec uses for pre-sig envelopes) |
| T4 | **ontology validity** | nothing | §2.2 well-formedness + §2.3 constraints |

T1 failing ⇒ STOP, report tamper (no further tiers can be trusted).
T2 failing ⇒ the proof history is broken; the ontology may still be read, but its
history is disproven.
T4 failing ⇒ the ontology data violates its own declared schema.

## 5. Threat model (what tampering is caught)

| tamper | caught by |
|---|---|
| change a node label / property in `ontology` | T1 (sig covers ontology) and T2 (ontology_hash mismatch) |
| change a receipt payload | T1 (sig covers seals) + T2 (`payload_hash` mismatch) |
| reorder / drop / splice a receipt | T2 (`prev_hash` linkage break) |
| forge a receipt with a valid-looking seal | T1 (sig covers seals — forgery breaks it); T3 if key held |
| swap `signer_pubkey` for attacker's key | T1 — pubkey is inside the signed bytes; attacker's sig needed, which the attacker can make, but then the bundle is *their* bundle (key continuity is the deployer's problem, same as any key distribution) |
| strip the signature | T1 fails closed — missing/malformed `bundle_sig` is rejection, not downgrade |

What this does NOT claim: key distribution (how the verifier learns the *right*
pubkey is out of scope — same as PGP/SSH known-hosts), or semantic truth of the
ontology's contents (receipts prove *what was sealed when*, not that the world
cooperated).

## 6. Reference implementation

Rust crate `open-ontology` (`~/workspace/open-ontology/`), binary `oo`:

```
oo keygen --out <seed-file>            # Ed25519 keypair; seed hex mode 600; prints pubkey
oo build  --spec <ontology.json> --seal-key <hex> --out <unsigned-bundle.json>
oo sign   --bundle <unsigned.json> --key <seed-file> --out <bundle.json>
oo verify <bundle.json> [--seal-key <hex>]   # third-party verify; tiered report
```

Tests (acceptance): round-trip build→export→verify passes; tampered bundle fails
(each row of §5 as a negative control); receipt chain validates authority-side
(`wrap_with` → `verify_chain_with` with the test key). `cargo test` green.

## 7. Organelle surface

Capability unit `open-ontology` (see `organelles/open-ontology.manifest.json` +
`open-ontology.execution.json`): ops `build`, `sign`, `verify`, `keygen`;
`verify` is ReadOnly, the rest Write; receipts content-addressed + sha256 + chained;
valence Candidate (new code, hermetic tests green, no independent audit yet).

---
*SPEC v1, 2026-10-10. Reuses `lucidota-receipt/1` unchanged. Bundle layer is the
third-party-verifiability extension the envelope spec anticipated.*
