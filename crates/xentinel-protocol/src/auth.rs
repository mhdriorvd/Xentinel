use std::fmt::Write as _;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Signer};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid signature encoding or length")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("release payload size mismatch: expected {expected}, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("release sha256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },
    #[error("serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub signature: String,
}

impl ReleaseManifest {
    pub fn signed(
        version: impl Into<String>,
        sha256: impl Into<String>,
        size_bytes: u64,
        signing_key: &SigningKey,
    ) -> Self {
        let version = version.into();
        let sha256 = sha256.into();
        let canonical = manifest_signing_bytes(&version, &sha256, size_bytes)
            .expect("canonical release manifest serialization cannot fail");
        let signature = STANDARD.encode(sign_bytes(signing_key, &canonical));
        Self {
            version,
            sha256,
            size_bytes,
            signature,
        }
    }
}

pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub fn sign_bytes(signing_key: &SigningKey, data: &[u8]) -> Vec<u8> {
    signing_key.sign(data).to_bytes().to_vec()
}

pub fn verify_signature(
    verifying_key: &VerifyingKey,
    data: &[u8],
    signature: &[u8],
) -> Result<(), AuthError> {
    let sig = Signature::from_slice(signature).map_err(|_| AuthError::InvalidSignature)?;
    verifying_key
        .verify_strict(data, &sig)
        .map_err(|_| AuthError::VerificationFailed)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn verify_release_manifest(
    manifest: &ReleaseManifest,
    payload: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<(), AuthError> {
    let actual_size = payload.len() as u64;
    if actual_size != manifest.size_bytes {
        return Err(AuthError::SizeMismatch {
            expected: manifest.size_bytes,
            actual: actual_size,
        });
    }

    let actual_sha = sha256_hex(payload);
    if !actual_sha.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(AuthError::Sha256Mismatch {
            expected: manifest.sha256.clone(),
            actual: actual_sha,
        });
    }

    let sig_bytes = STANDARD
        .decode(&manifest.signature)
        .map_err(|_| AuthError::InvalidSignature)?;
    let canonical = manifest_signing_bytes(&manifest.version, &manifest.sha256, manifest.size_bytes)?;
    verify_signature(verifying_key, &canonical, &sig_bytes)
}

fn manifest_signing_bytes(
    version: &str,
    sha256: &str,
    size_bytes: u64,
) -> Result<Vec<u8>, AuthError> {
    serde_json::to_vec(&("xentinel-release-v1", version, sha256, size_bytes))
        .map_err(|err| AuthError::Serialization(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_sign_and_verify_roundtrip_and_rejects_tampering() {
        let (sk, pk) = generate_keypair();
        let nonce = b"challenge-nonce-32-bytes-minimum";
        let sig = sign_bytes(&sk, nonce);
        assert!(verify_signature(&pk, nonce, &sig).is_ok());
        assert!(verify_signature(&pk, b"wrong-nonce", &sig).is_err());

        let (_, other_pk) = generate_keypair();
        assert!(verify_signature(&other_pk, nonce, &sig).is_err());
        assert!(matches!(
            verify_signature(&pk, nonce, b"short"),
            Err(AuthError::InvalidSignature)
        ));
    }

    #[test]
    fn release_manifest_rejects_sha256_or_signature_mismatch() {
        let (sk, pk) = generate_keypair();
        let payload = b"fake-agent-binary";
        let sha = sha256_hex(payload);
        let mut manifest = ReleaseManifest::signed("1.0.1", &sha, payload.len() as u64, &sk);
        assert!(verify_release_manifest(&manifest, payload, &pk).is_ok());
        assert!(verify_release_manifest(&manifest, b"tampered-binary", &pk).is_err());

        manifest.version = "1.0.2".into();
        assert!(matches!(
            verify_release_manifest(&manifest, payload, &pk),
            Err(AuthError::VerificationFailed)
        ));

        let mut size_tampered = ReleaseManifest::signed("1.0.1", &sha, payload.len() as u64, &sk);
        size_tampered.size_bytes += 1;
        assert!(matches!(
            verify_release_manifest(&size_tampered, payload, &pk),
            Err(AuthError::SizeMismatch { .. })
        ));

        let mut bad_b64 = ReleaseManifest::signed("1.0.1", &sha, payload.len() as u64, &sk);
        bad_b64.signature = "not-valid-base64!!!".into();
        assert!(matches!(
            verify_release_manifest(&bad_b64, payload, &pk),
            Err(AuthError::InvalidSignature)
        ));
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
