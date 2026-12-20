use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1v15::{Signature, SigningKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("RSA key generation/load failed: {0}")]
    KeyError(String),
    #[error("JWT serialization failed: {0}")]
    SerializeFailed(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize)]
pub struct JwkEntry {
    pub kty: &'static str,
    #[serde(rename = "use")]
    pub use_: &'static str,
    pub alg: &'static str,
    pub kid: String,
    pub n: String,
    pub e: String,
}

#[derive(Clone)]
pub struct KeyMaterial {
    signing_key: SigningKey<Sha256>,
    public_key: RsaPublicKey,
    pub kid: String,
    jwks_body: Value,
}

impl KeyMaterial {
    pub fn load_or_generate(
        pem_path: Option<&str>,
        configured_kid: Option<&str>,
    ) -> Result<Self, CryptoError> {
        let private_key = match pem_path {
            Some(path_str) => {
                let path = Path::new(path_str);
                if path.exists() {
                    let pem = std::fs::read_to_string(path)
                        .map_err(|e| CryptoError::KeyError(format!("read {path_str}: {e}")))?;
                    RsaPrivateKey::from_pkcs8_pem(&pem)
                        .map_err(|e| CryptoError::KeyError(format!("decode PEM {path_str}: {e}")))?
                } else {
                    let generated = generate_rsa_2048()?;
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent).map_err(|e| {
                                CryptoError::KeyError(format!("mkdir {}: {e}", parent.display()))
                            })?;
                        }
                    }
                    let pem = generated
                        .to_pkcs8_pem(LineEnding::LF)
                        .map_err(|e| CryptoError::KeyError(format!("encode PEM: {e}")))?;
                    std::fs::write(path, pem.as_bytes())
                        .map_err(|e| CryptoError::KeyError(format!("write {path_str}: {e}")))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let perms = std::fs::Permissions::from_mode(0o600);
                        let _ = std::fs::set_permissions(path, perms);
                    }
                    generated
                }
            }
            None => generate_rsa_2048()?,
        };

        Self::from_private_key(private_key, configured_kid)
    }

    pub fn from_private_key(
        private_key: RsaPrivateKey,
        configured_kid: Option<&str>,
    ) -> Result<Self, CryptoError> {
        let public_key = RsaPublicKey::from(&private_key);
        let n_bytes = public_key.n().to_bytes_be();
        let e_bytes = public_key.e().to_bytes_be();
        let n = URL_SAFE_NO_PAD.encode(&n_bytes);
        let e = URL_SAFE_NO_PAD.encode(&e_bytes);

        let kid = match configured_kid.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_string(),
            None => {
                let mut hasher = Sha256::new();
                hasher.update(&n_bytes);
                hasher.update(b".");
                hasher.update(&e_bytes);
                let digest = hasher.finalize();
                URL_SAFE_NO_PAD.encode(&digest[..12])
            }
        };

        let jwk = JwkEntry {
            kty: "RSA",
            use_: "sig",
            alg: "RS256",
            kid: kid.clone(),
            n,
            e,
        };
        let jwks_body = json!({ "keys": [jwk] });
        let signing_key = SigningKey::<Sha256>::new(private_key);

        Ok(Self {
            signing_key,
            public_key,
            kid,
            jwks_body,
        })
    }

    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public_key
    }

    pub fn jwks_value(&self) -> &Value {
        &self.jwks_body
    }

    pub fn sign_rs256_jwt(&self, claims: &Value) -> Result<String, CryptoError> {
        let header_json = serde_json::to_vec(&json!({
            "alg": "RS256",
            "typ": "JWT",
            "kid": self.kid,
        }))?;
        let payload_json = serde_json::to_vec(claims)?;

        let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

fn generate_rsa_2048() -> Result<RsaPrivateKey, CryptoError> {
    let mut rng = OsRng;
    RsaPrivateKey::new(&mut rng, 2048).map_err(|e| CryptoError::KeyError(e.to_string()))
}

pub fn random_opaque_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

/// Validates PKCE S256 verifier per RFC 7636 Section 4.1 & 4.6.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    let len = verifier.len();
    if !(43..=128).contains(&len) {
        return false;
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
