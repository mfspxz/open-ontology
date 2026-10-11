//! Open ontology + portable receipts (`open-ontology/1`, WO-ONTO).
//!
//! A vendor-neutral ontology format (nodes/edges/types/constraints as portable,
//! versioned data) plus a bundle format that carries an ontology together with
//! its proof history — hash-chained `lucidota-receipt/1` envelopes (reused from
//! the proof ledger, never reinvented) under one Ed25519 bundle signature that
//! any third party can verify offline, without the sealing authority in the room.

pub mod bundle;
pub mod keys;
pub mod ontology;
pub mod receipts;

/// Crate-level error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ontology: {0}")]
    Ontology(String),
    #[error("receipt: {0}")]
    Receipt(String),
    #[error("bundle: {0}")]
    Bundle(String),
    #[error("key: {0}")]
    Key(String),
    #[error("io: {0}")]
    Io(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

/// Current UTC time as RFC3339 `YYYY-MM-DDTHH:MM:SSZ`.
pub fn utc_now_rfc3339() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Days-from-civil (Howard Hinnant's algorithm), proleptic Gregorian.
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc3339_shape() {
        let ts = utc_now_rfc3339();
        assert!(ts.len() == 20 && ts.ends_with('Z') && ts.contains('T'));
    }
}
