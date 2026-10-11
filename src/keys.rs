//! Ed25519 bundle-signing keys (vetted `ed25519-dalek`, no hand-rolled crypto).
//!
//! The 32-byte seed is the secret. It is generated from the OS CSPRNG
//! (`/dev/urandom`; this reference implementation targets linux-x86_64 —
//! recorded in the organelle execution manifest) and stored as 64 hex chars,
//! file mode 600. The public key is derived and embedded in every bundle, so
//! third parties verify without any secret.

use std::fs::File;
use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::Error;

pub const SIG_ALG: &str = "ED25519";

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for &x in b {
        out.push(H[(x >> 4) as usize] as char);
        out.push(H[(x & 0x0F) as usize] as char);
    }
    out
}

fn unhex(s: &str) -> Result<Vec<u8>, Error> {
    if s.len() % 2 != 0 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Key("not hex".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| Error::Key(format!("bad hex: {}", e)))
        })
        .collect()
}

fn os_random_32() -> Result<[u8; 32], Error> {
    let mut f =
        File::open("/dev/urandom").map_err(|e| Error::Key(format!("no OS RNG: {}", e)))?;
    let mut buf = [0u8; 32];
    f.read_exact(&mut buf)
        .map_err(|e| Error::Key(format!("RNG read failed: {}", e)))?;
    Ok(buf)
}

/// n random bytes as hex (bundle ids, nonces).
pub fn random_hex(n: usize) -> Result<String, Error> {
    let mut f =
        File::open("/dev/urandom").map_err(|e| Error::Key(format!("no OS RNG: {}", e)))?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|e| Error::Key(format!("RNG read failed: {}", e)))?;
    Ok(hex(&buf))
}

/// Generate a fresh keypair. Returns (seed_hex, pubkey_hex).
pub fn generate() -> Result<(String, String), Error> {
    let seed = os_random_32()?;
    let sk = SigningKey::from_bytes(&seed);
    Ok((hex(&seed), hex(sk.verifying_key().as_bytes())))
}

/// Write a seed file with mode 600 (fail closed if the mode cannot be set).
pub fn write_seed_file(path: &str, seed_hex: &str) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, format!("{}\n", seed_hex))?;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// Load a signing key from a 64-hex-char seed file.
pub fn load_signing_key(path: &str) -> Result<SigningKey, Error> {
    let raw = std::fs::read_to_string(path)?.trim().to_string();
    let bytes = unhex(&raw)?;
    if bytes.len() != 32 {
        return Err(Error::Key(format!(
            "seed must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a 64-hex-char Ed25519 public key.
pub fn parse_pubkey(hexstr: &str) -> Result<VerifyingKey, Error> {
    let bytes = unhex(hexstr)?;
    if bytes.len() != 32 {
        return Err(Error::Key(format!(
            "pubkey must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&arr).map_err(|e| Error::Key(format!("bad pubkey: {}", e)))
}

/// Parse an `ED25519:<hex>` signature string.
pub fn parse_sig(sigstr: &str) -> Result<Signature, Error> {
    let (alg, hexsig) = sigstr
        .split_once(':')
        .ok_or_else(|| Error::Key("sig must be \"ALG:hex\"".into()))?;
    if alg != SIG_ALG {
        return Err(Error::Key(format!(
            "unsupported bundle sig alg {:?} (only {:?})",
            alg, SIG_ALG
        )));
    }
    let bytes = unhex(hexsig)?;
    if bytes.len() != 64 {
        return Err(Error::Key(format!(
            "signature must be 64 bytes (128 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&bytes);
    Ok(Signature::from_bytes(&arr))
}

/// `ED25519:<hex>` signature string for canonical bytes.
pub fn sign_to_string(sk: &SigningKey, canonical: &[u8]) -> String {
    format!("{}:{}", SIG_ALG, hex(&sk.sign(canonical).to_bytes()))
}

/// Verify a bundle signature. Pure Ed25519 — no secrets involved.
pub fn verify_sig(
    pubkey: &VerifyingKey,
    sig: &Signature,
    canonical: &[u8],
) -> Result<(), Error> {
    pubkey
        .verify(canonical, sig)
        .map_err(|e| Error::Key(format!("bundle signature invalid: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let (seed, pubhex) = generate().unwrap();
        let sk = load_signing_key_from_str(&seed).unwrap();
        let vk = parse_pubkey(&pubhex).unwrap();
        assert_eq!(hex(sk.verifying_key().as_bytes()), pubhex);
        let sig = sign_to_string(&sk, b"hello bundle");
        verify_sig(&vk, &parse_sig(&sig).unwrap(), b"hello bundle").unwrap();
        assert!(verify_sig(&vk, &parse_sig(&sig).unwrap(), b"tampered").is_err());
    }

    #[test]
    fn bad_alg_rejected() {
        assert!(parse_sig("HS256:abcd").is_err());
    }

    #[test]
    fn bad_seed_len_rejected() {
        assert!(load_signing_key_from_str("abcd").is_err());
    }

    fn load_signing_key_from_str(seed_hex: &str) -> Result<SigningKey, Error> {
        let bytes = unhex(seed_hex)?;
        if bytes.len() != 32 {
            return Err(Error::Key(format!(
                "seed must be 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(SigningKey::from_bytes(&seed))
    }
}
