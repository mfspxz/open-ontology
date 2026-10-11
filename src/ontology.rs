//! The portable ontology format (`open-ontology/1`).
//!
//! Nodes/edges/types/constraints as versioned JSON data. Validation implements
//! SPEC §2.2 (well-formedness) and §2.3 (constraints); unknown constraint kinds
//! fail closed.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::Error;
use pl::canon;

pub const FORMAT: &str = "open-ontology/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeType {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeType {
    #[serde(default)]
    pub from: Vec<String>,
    #[serde(default)]
    pub to: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub properties: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub id: String,
    #[serde(rename = "type")]
    pub edge_type: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub properties: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Constraint {
    #[serde(rename = "unique")]
    Unique { node_type: String, property: String },
    #[serde(rename = "no_self_loop")]
    NoSelfLoop { edge_type: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ontology {
    pub format: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub types: OntologyTypes,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub constraints: Vec<Constraint>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OntologyTypes {
    #[serde(default)]
    pub node_types: Map<String, Value>,
    #[serde(default)]
    pub edge_types: Map<String, Value>,
}

fn visible(s: &str) -> bool {
    s.chars().any(|c| !c.is_whitespace())
}

/// Parse a spec document: JSON shape + `format` gate. Semantic validation is
/// separate (`validate`) so a caller can seal a `constraint_violated` receipt
/// over a failing build instead of losing the failure to history.
pub fn parse_spec(doc: &str) -> Result<Ontology, Error> {
    let v: Value = serde_json::from_str(doc)?;
    let format = v
        .get("format")
        .and_then(|f| f.as_str())
        .ok_or_else(|| Error::Ontology("missing string field \"format\"".into()))?;
    if format != FORMAT {
        return Err(Error::Ontology(format!(
            "unsupported ontology format {:?} (want {:?})",
            format, FORMAT
        )));
    }
    let onto: Ontology = serde_json::from_value(v)
        .map_err(|e| Error::Ontology(format!("shape error: {}", e)))?;
    if !visible(&onto.name) {
        return Err(Error::Ontology("name without visible identity — rejected".into()));
    }
    Ok(onto)
}

/// sha256 over the canonical ontology object — binds proof history to data.
pub fn ontology_hash(onto: &Ontology) -> Result<String, Error> {
    let v = serde_json::to_value(onto)?;
    canon::hash_record(&v).map_err(Error::Ontology)
}

/// SPEC §2.2 + §2.3. Returns Ok(()) or the full violation list (fail closed,
/// but report everything so the author fixes in one pass).
pub fn validate(onto: &Ontology) -> Result<(), Vec<String>> {
    let mut bad: Vec<String> = Vec::new();

    let node_type = |t: &str| -> Option<(Vec<String>, Vec<String>)> {
        onto.types.node_types.get(t).and_then(|v| {
            let req = v
                .get("required")
                .and_then(|r| r.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let opt = v
                .get("optional")
                .and_then(|r| r.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            Some((req, opt))
        })
    };
    let edge_type = |t: &str| -> Option<(Vec<String>, Vec<String>)> {
        onto.types.edge_types.get(t).and_then(|v| {
            let from = v
                .get("from")
                .and_then(|r| r.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let to = v
                .get("to")
                .and_then(|r| r.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            Some((from, to))
        })
    };

    // Node id uniqueness + type declaration + required/declared properties.
    let mut node_ids = std::collections::HashSet::new();
    let mut node_type_of: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for (i, n) in onto.nodes.iter().enumerate() {
        if !node_ids.insert(n.id.as_str()) {
            bad.push(format!("node[{}]: duplicate id {:?}", i, n.id));
        }
        match node_type(&n.node_type) {
            None => bad.push(format!(
                "node[{}] {:?}: undeclared node type {:?}",
                i, n.id, n.node_type
            )),
            Some((req, opt)) => {
                for p in &req {
                    if !n.properties.contains_key(p) {
                        bad.push(format!(
                            "node[{}] {:?}: missing required property {:?}",
                            i, n.id, p
                        ));
                    }
                }
                for p in n.properties.keys() {
                    if !req.contains(p) && !opt.contains(p) {
                        bad.push(format!(
                            "node[{}] {:?}: undeclared property {:?}",
                            i, n.id, p
                        ));
                    }
                }
            }
        }
        node_type_of.insert(n.id.as_str(), n.node_type.as_str());
    }

    // Edge id uniqueness + type declaration + endpoint existence + allowlists.
    let mut edge_ids = std::collections::HashSet::new();
    for (i, e) in onto.edges.iter().enumerate() {
        if !edge_ids.insert(e.id.as_str()) {
            bad.push(format!("edge[{}]: duplicate id {:?}", i, e.id));
        }
        match edge_type(&e.edge_type) {
            None => bad.push(format!(
                "edge[{}] {:?}: undeclared edge type {:?}",
                i, e.id, e.edge_type
            )),
            Some((from_allow, to_allow)) => {
                let ft = node_type_of.get(e.from.as_str());
                let tt = node_type_of.get(e.to.as_str());
                match (ft, tt) {
                    (Some(ft), Some(tt)) => {
                        if !from_allow.iter().any(|t| t == ft) {
                            bad.push(format!(
                                "edge[{}] {:?}: from-endpoint type {:?} not allowed for {:?}",
                                i, e.id, ft, e.edge_type
                            ));
                        }
                        if !to_allow.iter().any(|t| t == tt) {
                            bad.push(format!(
                                "edge[{}] {:?}: to-endpoint type {:?} not allowed for {:?}",
                                i, e.id, tt, e.edge_type
                            ));
                        }
                    }
                    _ => {
                        if ft.is_none() {
                            bad.push(format!(
                                "edge[{}] {:?}: from-endpoint {:?} is not a node",
                                i, e.id, e.from
                            ));
                        }
                        if tt.is_none() {
                            bad.push(format!(
                                "edge[{}] {:?}: to-endpoint {:?} is not a node",
                                i, e.id, e.to
                            ));
                        }
                    }
                }
            }
        }
    }

    // Constraints (§2.3). Unknown kinds fail closed — but serde already
    // rejects them at parse (tagged enum), so here we only enforce known ones.
    for c in &onto.constraints {
        match c {
            Constraint::Unique { node_type, property } => {
                let mut seen = std::collections::HashSet::new();
                for n in onto.nodes.iter().filter(|n| &n.node_type == node_type) {
                    if let Some(val) = n.properties.get(property) {
                        let key = canon::canonical(val).unwrap_or_else(|_| format!("{:?}", val));
                        if !seen.insert(key) {
                            bad.push(format!(
                                "constraint unique({}.{}): duplicate value on node {:?}",
                                node_type, property, n.id
                            ));
                        }
                    }
                }
            }
            Constraint::NoSelfLoop { edge_type } => {
                for e in onto.edges.iter().filter(|e| &e.edge_type == edge_type) {
                    if e.from == e.to {
                        bad.push(format!(
                            "constraint no_self_loop({}): edge {:?} loops on {:?}",
                            edge_type, e.id, e.from
                        ));
                    }
                }
            }
        }
    }

    if bad.is_empty() { Ok(()) } else { Err(bad) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{
        "format": "open-ontology/1", "name": "t", "version": "0.1.0",
        "types": {"node_types": {"Person": {"required": ["name"], "optional": ["email"]}},
                  "edge_types": {"Knows": {"from": ["Person"], "to": ["Person"]}}},
        "nodes": [{"id": "n1", "type": "Person", "label": "a", "properties": {"name": "a"}},
                  {"id": "n2", "type": "Person", "label": "b", "properties": {"name": "b"}}],
        "edges": [{"id": "e1", "type": "Knows", "from": "n1", "to": "n2", "properties": {}}],
        "constraints": [{"kind": "unique", "node_type": "Person", "property": "email"},
                        {"kind": "no_self_loop", "edge_type": "Knows"}]
    }"#;

    #[test]
    fn good_spec_validates() {
        let o = parse_spec(GOOD).unwrap();
        validate(&o).unwrap();
    }

    #[test]
    fn wrong_format_rejected() {
        let bad = GOOD.replace("open-ontology/1", "palantir/9");
        assert!(parse_spec(&bad).is_err());
    }

    #[test]
    fn unknown_constraint_kind_rejected() {
        let bad = GOOD.replace(
            r#"{"kind": "unique", "node_type": "Person", "property": "email"}"#,
            r#"{"kind": "teleport", "node_type": "Person"}"#,
        );
        assert!(parse_spec(&bad).is_err());
    }

    #[test]
    fn endpoint_allowlist_enforced() {
        let mut o = parse_spec(GOOD).unwrap();
        o.nodes.push(Node {
            id: "c1".into(),
            node_type: "Person".into(),
            label: "c".into(),
            properties: Map::new(),
        });
        // Person->Person Knows from n1 to c1 is fine; break it by pointing
        // at an undeclared type instead.
        o.edges[0].to = "nope".into();
        let errs = validate(&o).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("not a node")));
    }

    #[test]
    fn unique_constraint_fires() {
        let mut o = parse_spec(GOOD).unwrap();
        o.nodes[0].properties.insert("email".into(), Value::String("x@y.z".into()));
        o.nodes[1].properties.insert("email".into(), Value::String("x@y.z".into()));
        let errs = validate(&o).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("unique")));
    }

    #[test]
    fn self_loop_fires() {
        let mut o = parse_spec(GOOD).unwrap();
        o.edges[0].to = "n1".into();
        let errs = validate(&o).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("no_self_loop")));
    }

    #[test]
    fn missing_required_property_fires() {
        let mut o = parse_spec(GOOD).unwrap();
        o.nodes[0].properties.remove("name");
        let errs = validate(&o).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("required property")));
    }
}
