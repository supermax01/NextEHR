use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::BTreeMap;

const ENC_PREFIX: &str = "enc:v1:";
type HmacSha256 = Hmac<Sha256>;

/// RFC 5869 HKDF-SHA256 domain-separated key derivation (single 32-byte block).
pub fn derive_subkey_hkdf(secret: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let actual_salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    let mut prk_mac = <HmacSha256 as Mac>::new_from_slice(actual_salt).expect("HMAC salt valid");
    prk_mac.update(secret);
    let prk = prk_mac.finalize().into_bytes();

    let mut okm_mac = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC PRK valid");
    okm_mac.update(info);
    okm_mac.update(&[1u8]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm_mac.finalize().into_bytes());
    out
}

/// Constant-time byte slice equality comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// PBKDF2-HMAC-SHA256 passcode key derivation with per-record salt.
pub fn derive_passcode_hash(salt: &str, passcode: &str) -> String {
    const ROUNDS: u32 = 15_000;
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(passcode.as_bytes()).expect("HMAC accepts any key");
    mac.update(salt.as_bytes());
    mac.update(&1u32.to_be_bytes());
    let mut u = [0u8; 32];
    u.copy_from_slice(&mac.finalize().into_bytes());
    let mut acc = u;
    for _ in 1..ROUNDS {
        let mut step =
            <HmacSha256 as Mac>::new_from_slice(passcode.as_bytes()).expect("HMAC accepts any key");
        step.update(&u);
        u.copy_from_slice(&step.finalize().into_bytes());
        for (dst, src) in acc.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    hex::encode(acc)
}

/// Master Key Encryption Key (KEK) abstraction supporting local HKDF ciphers and cloud KMS wrappers.
pub trait KeyProvider: Send + Sync {
    fn active_kek_id(&self) -> &str;
    fn wrap_dek(&self, patient_id: &str, dek: &[u8; 32]) -> Result<String, String>;
    fn unwrap_dek(&self, patient_id: &str, wrapped: &str) -> Result<[u8; 32], String>;
}

/// Master Key Encryption Key (KEK) wrapper for per-patient envelope encryption (AES-256-GCM).
#[derive(Clone)]
pub struct EnvelopeCipher {
    master_kek: [u8; 32],
}

impl EnvelopeCipher {
    pub fn from_secret(secret: &[u8]) -> Self {
        Self {
            master_kek: derive_subkey_hkdf(
                secret,
                b"nextehr-kek-salt-v1",
                b"nextehr-master-kek-v1",
            ),
        }
    }

    pub fn generate_dek() -> [u8; 32] {
        let mut dek = [0u8; 32];
        rand::rng().fill_bytes(&mut dek);
        dek
    }

    pub fn wrap_dek(&self, patient_id: &str, dek: &[u8; 32]) -> Result<String, String> {
        encrypt_with_key(
            &self.master_kek,
            format!("dek:{}", patient_id).as_bytes(),
            dek,
        )
    }

    pub fn unwrap_dek(&self, patient_id: &str, wrapped: &str) -> Result<[u8; 32], String> {
        let bytes = decrypt_with_key(
            &self.master_kek,
            format!("dek:{}", patient_id).as_bytes(),
            wrapped,
        )?;
        if bytes.len() != 32 {
            return Err("invalid wrapped DEK length".to_string());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    pub fn encrypt_resource_json(
        dek: &[u8; 32],
        aad: &str,
        plaintext: &str,
    ) -> Result<String, String> {
        encrypt_with_key(dek, aad.as_bytes(), plaintext.as_bytes())
    }

    pub fn decrypt_resource_json(
        dek: &[u8; 32],
        aad: &str,
        stored: &str,
    ) -> Result<String, String> {
        if !stored.starts_with(ENC_PREFIX) {
            return Err("Unencrypted resource envelope rejected (fail-closed)".to_string());
        }
        let plain = decrypt_with_key(dek, aad.as_bytes(), stored)?;
        String::from_utf8(plain).map_err(|e| format!("UTF-8 decode error: {}", e))
    }
}

impl KeyProvider for EnvelopeCipher {
    fn active_kek_id(&self) -> &str {
        "local-kek-v1"
    }

    fn wrap_dek(&self, patient_id: &str, dek: &[u8; 32]) -> Result<String, String> {
        EnvelopeCipher::wrap_dek(self, patient_id, dek)
    }

    fn unwrap_dek(&self, patient_id: &str, wrapped: &str) -> Result<[u8; 32], String> {
        EnvelopeCipher::unwrap_dek(self, patient_id, wrapped)
    }
}

/// Versioned local KEK provider supporting zero-downtime key rotation (`kek:<id>:enc:v1:...`).
#[derive(Clone)]
pub struct VersionedLocalKeyProvider {
    kek_id: String,
    active_cipher: EnvelopeCipher,
}

impl VersionedLocalKeyProvider {
    pub fn new(kek_id: impl Into<String>, secret: &[u8]) -> Self {
        Self {
            kek_id: kek_id.into(),
            active_cipher: EnvelopeCipher::from_secret(secret),
        }
    }
}

impl KeyProvider for VersionedLocalKeyProvider {
    fn active_kek_id(&self) -> &str {
        &self.kek_id
    }

    fn wrap_dek(&self, patient_id: &str, dek: &[u8; 32]) -> Result<String, String> {
        let inner = self.active_cipher.wrap_dek(patient_id, dek)?;
        Ok(format!("kek:{}:{}", self.kek_id, inner))
    }

    fn unwrap_dek(&self, patient_id: &str, wrapped: &str) -> Result<[u8; 32], String> {
        if let Some(rest) = wrapped.strip_prefix("kek:")
            && let Some((kid, inner)) = rest.split_once(':')
        {
            if kid != self.kek_id {
                return Err(format!(
                    "KEK version mismatch (expected '{}', got '{}')",
                    self.kek_id, kid
                ));
            }
            return self.active_cipher.unwrap_dek(patient_id, inner);
        }
        self.active_cipher.unwrap_dek(patient_id, wrapped)
    }
}

/// Multi-version local KEK ring wrapping with the active KEK and unwrapping across active,
/// previously rotated KEKs, or legacy unversioned `enc:v1:...` wrapped DEKs.
#[derive(Clone)]
pub struct MultiVersionKeyRing {
    active_kek_id: String,
    active_cipher: EnvelopeCipher,
    previous_ciphers: BTreeMap<String, EnvelopeCipher>,
}

impl MultiVersionKeyRing {
    pub fn new(kek_id: impl Into<String>, secret: &[u8]) -> Self {
        Self {
            active_kek_id: kek_id.into(),
            active_cipher: EnvelopeCipher::from_secret(secret),
            previous_ciphers: BTreeMap::new(),
        }
    }

    pub fn with_previous_key(mut self, prev_kek_id: impl Into<String>, prev_secret: &[u8]) -> Self {
        self.previous_ciphers
            .insert(prev_kek_id.into(), EnvelopeCipher::from_secret(prev_secret));
        self
    }
}

impl KeyProvider for MultiVersionKeyRing {
    fn active_kek_id(&self) -> &str {
        &self.active_kek_id
    }

    fn wrap_dek(&self, patient_id: &str, dek: &[u8; 32]) -> Result<String, String> {
        let inner = self.active_cipher.wrap_dek(patient_id, dek)?;
        Ok(format!("kek:{}:{}", self.active_kek_id, inner))
    }

    fn unwrap_dek(&self, patient_id: &str, wrapped: &str) -> Result<[u8; 32], String> {
        if let Some(rest) = wrapped.strip_prefix("kek:")
            && let Some((kid, inner)) = rest.split_once(':')
        {
            if kid == self.active_kek_id {
                return self.active_cipher.unwrap_dek(patient_id, inner);
            }
            if let Some(prev) = self.previous_ciphers.get(kid) {
                return prev.unwrap_dek(patient_id, inner);
            }
            return Err(format!("Unknown KEK version '{}'", kid));
        }

        // Legacy unversioned `enc:v1:...` fallback: try active cipher, then previous ciphers.
        if let Ok(dek) = self.active_cipher.unwrap_dek(patient_id, wrapped) {
            return Ok(dek);
        }
        for prev in self.previous_ciphers.values() {
            if let Ok(dek) = prev.unwrap_dek(patient_id, wrapped) {
                return Ok(dek);
            }
        }
        Err("Failed to unwrap legacy DEK across active or previous KEKs".to_string())
    }
}

fn encrypt_with_key(key_bytes: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<String, String> {
    let key = Key::<Aes256Gcm>::from_slice(key_bytes);
    let cipher = Aes256Gcm::new(key);
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| format!("AES-GCM encrypt failed: {}", e))?;

    Ok(format!(
        "{}{}:{}",
        ENC_PREFIX,
        STANDARD.encode(nonce_bytes),
        STANDARD.encode(ct)
    ))
}

fn decrypt_with_key(key_bytes: &[u8; 32], aad: &[u8], encoded: &str) -> Result<Vec<u8>, String> {
    let rest = encoded
        .strip_prefix(ENC_PREFIX)
        .ok_or_else(|| "missing enc:v1 prefix".to_string())?;
    let (nonce_b64, ct_b64) = rest
        .split_once(':')
        .ok_or_else(|| "malformed encrypted envelope".to_string())?;
    let nonce_bytes = STANDARD
        .decode(nonce_b64)
        .map_err(|e| format!("invalid nonce base64: {}", e))?;
    if nonce_bytes.len() != 12 {
        return Err("invalid nonce length".to_string());
    }
    let ct = STANDARD
        .decode(ct_b64)
        .map_err(|e| format!("invalid ciphertext base64: {}", e))?;

    let key = Key::<Aes256Gcm>::from_slice(key_bytes);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: &ct, aad })
        .map_err(|_| "AEAD decryption/authentication failed (tampered or shredded)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_tamper_detection() {
        let cipher = EnvelopeCipher::from_secret(b"test-kek");
        let dek = EnvelopeCipher::generate_dek();
        let wrapped = cipher.wrap_dek("p1", &dek).unwrap();
        let unwrapped = cipher.unwrap_dek("p1", &wrapped).unwrap();
        assert_eq!(dek, unwrapped);

        let enc =
            EnvelopeCipher::encrypt_resource_json(&dek, "p1|Patient|p1", r#"{"a":1}"#).unwrap();
        assert!(enc.starts_with("enc:v1:"));
        let dec = EnvelopeCipher::decrypt_resource_json(&dek, "p1|Patient|p1", &enc).unwrap();
        assert_eq!(dec, r#"{"a":1}"#);

        // Wrong AAD must fail
        assert!(EnvelopeCipher::decrypt_resource_json(&dek, "p2|Patient|p1", &enc).is_err());
    }

    #[test]
    fn multi_version_keyring_unwraps_active_previous_and_legacy() {
        let legacy_cipher = EnvelopeCipher::from_secret(b"legacy-secret-key-material-00001");
        let v1_provider =
            VersionedLocalKeyProvider::new("kek-v1", b"v1-secret-key-material-000000001");
        let ring = MultiVersionKeyRing::new("kek-v2", b"v2-secret-key-material-000000001")
            .with_previous_key("kek-v1", b"v1-secret-key-material-000000001")
            .with_previous_key("local-kek-v1", b"legacy-secret-key-material-00001");

        let dek = EnvelopeCipher::generate_dek();
        let wrapped_legacy = legacy_cipher.wrap_dek("p1", &dek).unwrap();
        let wrapped_v1 = v1_provider.wrap_dek("p1", &dek).unwrap();
        let wrapped_v2 = ring.wrap_dek("p1", &dek).unwrap();

        assert!(wrapped_v2.starts_with("kek:kek-v2:enc:v1:"));
        assert_eq!(ring.active_kek_id(), "kek-v2");
        assert_eq!(ring.unwrap_dek("p1", &wrapped_legacy).unwrap(), dek);
        assert_eq!(ring.unwrap_dek("p1", &wrapped_v1).unwrap(), dek);
        assert_eq!(ring.unwrap_dek("p1", &wrapped_v2).unwrap(), dek);

        // Unknown KEK version must fail closed
        let unknown = VersionedLocalKeyProvider::new("kek-v99", b"unknown-secret")
            .wrap_dek("p1", &dek)
            .unwrap();
        assert!(ring.unwrap_dek("p1", &unknown).is_err());
    }
}
