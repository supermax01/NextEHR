use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Arc;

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

/// Default active KEK id for local / dev rings (byte-compatible with legacy `EnvelopeCipher`).
pub const DEFAULT_LOCAL_KEK_ID: &str = "local-kek-v1";
/// Standby KEK id pre-provisioned in `SyntheticOnly` / demo rings for secretless rotation.
pub const DEFAULT_STANDBY_KEK_ID: &str = "kms-kek-v2";

/// Master Key Encryption Key (KEK) abstraction supporting local HKDF ciphers and cloud KMS wrappers.
pub trait KeyProvider: Send + Sync {
    fn active_kek_id(&self) -> &str;
    fn wrap_dek(&self, patient_id: &str, dek: &[u8; 32]) -> Result<String, String>;
    fn unwrap_dek(&self, patient_id: &str, wrapped: &str) -> Result<[u8; 32], String>;

    /// Every KEK id this provider can wrap/unwrap with (active first). Default: active only.
    fn provisioned_kek_ids(&self) -> Vec<String> {
        vec![self.active_kek_id().to_string()]
    }

    /// True when `kek_id` is provisioned in this provider.
    fn has_kek_id(&self, kek_id: &str) -> bool {
        self.provisioned_kek_ids().iter().any(|k| k == kek_id)
    }

    /// Wraps a DEK under a specific provisioned KEK id (multi-replica: the persisted
    /// `system_settings.active_kek_id` may be ahead of this replica's in-memory active id).
    /// Default: only the active id is supported.
    fn wrap_dek_with_kek_id(
        &self,
        kek_id: &str,
        patient_id: &str,
        dek: &[u8; 32],
    ) -> Result<String, String> {
        if kek_id == self.active_kek_id() {
            self.wrap_dek(patient_id, dek)
        } else {
            Err(format!(
                "KEK '{}' is not provisioned in this key provider",
                kek_id
            ))
        }
    }

    /// Secretless rotation: returns a new provider whose active KEK is the pre-provisioned
    /// `new_kek_id`. Default: unsupported.
    fn promote_provisioned_kek(&self, new_kek_id: &str) -> Result<Arc<dyn KeyProvider>, String> {
        Err(format!(
            "kek_not_provisioned: KEK '{}' is not provisioned (provider does not support secretless rotation)",
            new_kek_id
        ))
    }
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

/// Deterministically derives standby KEK secret material for `kek_id` from a parent secret
/// (HKDF-SHA256, domain-separated per kid). Used to pre-provision `kms-kek-v2` in demo rings.
pub fn derive_standby_kek_secret(parent_secret: &[u8], kek_id: &str) -> [u8; 32] {
    derive_subkey_hkdf(
        parent_secret,
        b"nextehr-standby-kek-salt-v1",
        format!("nextehr-standby-kek:{}", kek_id).as_bytes(),
    )
}

/// Validates a KEK id used inside the `kek:<id>:enc:v1:...` wrapped-DEK envelope.
pub fn validate_kek_id(kek_id: &str) -> Result<(), String> {
    if kek_id.is_empty() || kek_id.len() > 128 {
        return Err("KEK id must be 1..=128 characters".to_string());
    }
    if !kek_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "KEK id '{}' contains invalid characters (allowed: A-Z a-z 0-9 - _ .)",
            kek_id
        ));
    }
    Ok(())
}

/// Parses `"kid1=secret1,kid2=secret2"` KEK lists (`NEXTEHR_PREVIOUS_KEKS` / `NEXTEHR_STANDBY_KEKS`).
/// Whitespace around entries is trimmed; a blank value yields an empty list. Malformed entries
/// (missing `=`, empty kid/secret, invalid kid characters, duplicate kids) are rejected.
pub fn parse_kek_list(raw: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    if raw.trim().is_empty() {
        return Ok(out);
    }
    for (idx, entry) in raw.split(',').enumerate() {
        let entry = entry.trim();
        let Some((kid, secret)) = entry.split_once('=') else {
            return Err(format!(
                "malformed KEK list entry #{} (expected kid=secret)",
                idx + 1
            ));
        };
        let kid = kid.trim();
        let secret = secret.trim();
        validate_kek_id(kid)?;
        if secret.is_empty() {
            return Err(format!("KEK list entry '{}' has an empty secret", kid));
        }
        if out.iter().any(|(k, _)| k == kid) {
            return Err(format!("duplicate KEK id '{}' in KEK list", kid));
        }
        out.push((kid.to_string(), secret.as_bytes().to_vec()));
    }
    Ok(out)
}

/// Multi-version local KEK ring wrapping with the active KEK and unwrapping across active,
/// previously rotated KEKs, pre-provisioned standby KEKs, or legacy unversioned `enc:v1:...`
/// wrapped DEKs. Secretless rotation promotes a standby (or previous) KEK to active.
#[derive(Clone)]
pub struct MultiVersionKeyRing {
    active_kek_id: String,
    active_cipher: EnvelopeCipher,
    previous_ciphers: BTreeMap<String, EnvelopeCipher>,
    standby_ciphers: BTreeMap<String, EnvelopeCipher>,
}

impl MultiVersionKeyRing {
    pub fn new(kek_id: impl Into<String>, secret: &[u8]) -> Self {
        Self {
            active_kek_id: kek_id.into(),
            active_cipher: EnvelopeCipher::from_secret(secret),
            previous_ciphers: BTreeMap::new(),
            standby_ciphers: BTreeMap::new(),
        }
    }

    pub fn with_previous_key(mut self, prev_kek_id: impl Into<String>, prev_secret: &[u8]) -> Self {
        self.previous_ciphers
            .insert(prev_kek_id.into(), EnvelopeCipher::from_secret(prev_secret));
        self
    }

    /// Pre-provisions a standby KEK (unwrap-capable, promotable via `promote_standby_key`).
    pub fn with_standby_key(mut self, standby_kek_id: impl Into<String>, secret: &[u8]) -> Self {
        self.standby_ciphers
            .insert(standby_kek_id.into(), EnvelopeCipher::from_secret(secret));
        self
    }

    /// Dev / demo / in-memory ring: active `local-kek-v1` = `EnvelopeCipher::from_secret(kek_secret)`
    /// (unwraps legacy `enc:v1:` and `kek:local-kek-v1:` DEKs) + standby `kms-kek-v2` derived
    /// deterministically via HKDF from the same secret.
    pub fn dev_ring_from_secret(kek_secret: &[u8]) -> Self {
        let standby = derive_standby_kek_secret(kek_secret, DEFAULT_STANDBY_KEK_ID);
        Self::new(DEFAULT_LOCAL_KEK_ID, kek_secret)
            .with_standby_key(DEFAULT_STANDBY_KEK_ID, &standby)
    }

    /// Builds the ring from `NEXTEHR_MASTER_KEK_ID` (default `local-kek-v1`), `NEXTEHR_MASTER_KEK`
    /// (else `fallback_kek_secret`), `NEXTEHR_PREVIOUS_KEKS`, `NEXTEHR_STANDBY_KEKS`. In synthetic
    /// mode with no `NEXTEHR_STANDBY_KEKS`, pre-provisions standby `kms-kek-v2` derived from the
    /// active secret (unless that kid is already active/previous).
    pub fn from_env(fallback_kek_secret: &[u8], synthetic_mode: bool) -> Result<Self, String> {
        Self::from_env_lookup(
            |k| std::env::var(k).ok(),
            fallback_kek_secret,
            synthetic_mode,
        )
    }

    /// Same as [`MultiVersionKeyRing::from_env`] with an injectable variable lookup (tests).
    pub fn from_env_lookup<F>(
        lookup: F,
        fallback_kek_secret: &[u8],
        synthetic_mode: bool,
    ) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_blank = |k: &str| lookup(k).filter(|v| !v.trim().is_empty());
        let active_id = non_blank("NEXTEHR_MASTER_KEK_ID")
            .map(|v| v.trim().to_string())
            .unwrap_or_else(|| DEFAULT_LOCAL_KEK_ID.to_string());
        validate_kek_id(&active_id).map_err(|e| format!("NEXTEHR_MASTER_KEK_ID: {}", e))?;
        let active_secret: Vec<u8> = match lookup("NEXTEHR_MASTER_KEK") {
            Some(v) if !v.is_empty() => v.into_bytes(),
            _ => fallback_kek_secret.to_vec(),
        };
        if active_secret.is_empty() {
            return Err(
                "NEXTEHR_MASTER_KEK (or fallback KEK secret) must not be empty".to_string(),
            );
        }
        let previous = parse_kek_list(&lookup("NEXTEHR_PREVIOUS_KEKS").unwrap_or_default())
            .map_err(|e| format!("NEXTEHR_PREVIOUS_KEKS: {}", e))?;
        let standby_raw = non_blank("NEXTEHR_STANDBY_KEKS");
        let standby = parse_kek_list(standby_raw.as_deref().unwrap_or_default())
            .map_err(|e| format!("NEXTEHR_STANDBY_KEKS: {}", e))?;

        let mut ring = Self::new(active_id.clone(), &active_secret);
        for (kid, secret) in &previous {
            if *kid == active_id {
                return Err(format!(
                    "NEXTEHR_PREVIOUS_KEKS: kid '{}' duplicates the active KEK id",
                    kid
                ));
            }
            ring = ring.with_previous_key(kid.clone(), secret);
        }
        for (kid, secret) in &standby {
            if *kid == active_id || ring.previous_ciphers.contains_key(kid) {
                return Err(format!(
                    "NEXTEHR_STANDBY_KEKS: kid '{}' duplicates an active/previous KEK id",
                    kid
                ));
            }
            ring = ring.with_standby_key(kid.clone(), secret);
        }
        if synthetic_mode && standby_raw.is_none() && !ring.has_kek_id(DEFAULT_STANDBY_KEK_ID) {
            let derived = derive_standby_kek_secret(&active_secret, DEFAULT_STANDBY_KEK_ID);
            ring = ring.with_standby_key(DEFAULT_STANDBY_KEK_ID, &derived);
        }
        Ok(ring)
    }

    /// True when `kek_id` is the active, a previous, or a standby KEK in this ring.
    pub fn has_kek_id(&self, kek_id: &str) -> bool {
        kek_id == self.active_kek_id
            || self.previous_ciphers.contains_key(kek_id)
            || self.standby_ciphers.contains_key(kek_id)
    }

    /// Previous (retired, unwrap-only) KEK ids.
    pub fn previous_kek_ids(&self) -> Vec<String> {
        self.previous_ciphers.keys().cloned().collect()
    }

    /// Pre-provisioned standby KEK ids.
    pub fn standby_kek_ids(&self) -> Vec<String> {
        self.standby_ciphers.keys().cloned().collect()
    }

    /// Secretless rotation: returns a new ring whose active KEK is `new_kek_id` (taken from the
    /// standby or previous set); the old active KEK moves to `previous_ciphers` so existing DEKs
    /// stay unwrappable. Promoting the already-active kid is an idempotent no-op. Never accepts
    /// raw secret bytes.
    pub fn promote_standby_key(&self, new_kek_id: &str) -> Result<MultiVersionKeyRing, String> {
        if new_kek_id == self.active_kek_id {
            return Ok(self.clone());
        }
        let mut next = self.clone();
        let promoted = if let Some(c) = next.standby_ciphers.remove(new_kek_id) {
            c
        } else if let Some(c) = next.previous_ciphers.remove(new_kek_id) {
            c
        } else {
            return Err(format!(
                "kek_not_provisioned: KEK '{}' is not in the ring",
                new_kek_id
            ));
        };
        let old_id = std::mem::replace(&mut next.active_kek_id, new_kek_id.to_string());
        let old_cipher = std::mem::replace(&mut next.active_cipher, promoted);
        next.previous_ciphers.insert(old_id, old_cipher);
        Ok(next)
    }

    fn cipher_for(&self, kek_id: &str) -> Option<&EnvelopeCipher> {
        if kek_id == self.active_kek_id {
            return Some(&self.active_cipher);
        }
        self.previous_ciphers
            .get(kek_id)
            .or_else(|| self.standby_ciphers.get(kek_id))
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
            // Active, previous, or standby (another replica may already have promoted it).
            if let Some(cipher) = self.cipher_for(kid) {
                return cipher.unwrap_dek(patient_id, inner);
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

    fn provisioned_kek_ids(&self) -> Vec<String> {
        let mut ids = vec![self.active_kek_id.clone()];
        let mut rest: Vec<String> = self
            .previous_ciphers
            .keys()
            .chain(self.standby_ciphers.keys())
            .filter(|k| **k != self.active_kek_id)
            .cloned()
            .collect();
        rest.sort();
        rest.dedup();
        ids.extend(rest);
        ids
    }

    fn has_kek_id(&self, kek_id: &str) -> bool {
        MultiVersionKeyRing::has_kek_id(self, kek_id)
    }

    fn wrap_dek_with_kek_id(
        &self,
        kek_id: &str,
        patient_id: &str,
        dek: &[u8; 32],
    ) -> Result<String, String> {
        let cipher = self
            .cipher_for(kek_id)
            .ok_or_else(|| format!("KEK '{}' is not provisioned in this key ring", kek_id))?;
        let inner = cipher.wrap_dek(patient_id, dek)?;
        Ok(format!("kek:{}:{}", kek_id, inner))
    }

    fn promote_provisioned_kek(&self, new_kek_id: &str) -> Result<Arc<dyn KeyProvider>, String> {
        Ok(Arc::new(self.promote_standby_key(new_kek_id)?))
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

    #[test]
    fn dev_ring_is_byte_compatible_with_legacy_envelope_cipher() {
        let secret = b"dev-kek-secret-material-0000001";
        let legacy = EnvelopeCipher::from_secret(secret);
        let versioned = VersionedLocalKeyProvider::new("local-kek-v1", secret);
        let ring = MultiVersionKeyRing::dev_ring_from_secret(secret);
        let dek = EnvelopeCipher::generate_dek();

        assert_eq!(ring.active_kek_id(), "local-kek-v1");
        assert!(ring.has_kek_id("kms-kek-v2"));
        assert_eq!(
            ring.provisioned_kek_ids(),
            vec!["local-kek-v1".to_string(), "kms-kek-v2".to_string()]
        );
        let legacy_wrapped = legacy.wrap_dek("p1", &dek).unwrap();
        let versioned_wrapped = versioned.wrap_dek("p1", &dek).unwrap();
        assert_eq!(ring.unwrap_dek("p1", &legacy_wrapped).unwrap(), dek);
        assert_eq!(ring.unwrap_dek("p1", &versioned_wrapped).unwrap(), dek);
        // Ring-wrapped DEKs remain readable by the legacy versioned provider.
        let ring_wrapped = ring.wrap_dek("p1", &dek).unwrap();
        assert!(ring_wrapped.starts_with("kek:local-kek-v1:enc:v1:"));
        assert_eq!(versioned.unwrap_dek("p1", &ring_wrapped).unwrap(), dek);

        // Standby derivation is deterministic across rings built from the same secret.
        let ring2 = MultiVersionKeyRing::dev_ring_from_secret(secret);
        let standby_wrapped = ring.wrap_dek_with_kek_id("kms-kek-v2", "p1", &dek).unwrap();
        assert!(standby_wrapped.starts_with("kek:kms-kek-v2:enc:v1:"));
        assert_eq!(ring2.unwrap_dek("p1", &standby_wrapped).unwrap(), dek);
        // Different secret => different standby key.
        let other = MultiVersionKeyRing::dev_ring_from_secret(b"another-dev-secret");
        assert!(other.unwrap_dek("p1", &standby_wrapped).is_err());
        assert!(ring.wrap_dek_with_kek_id("kek-v99", "p1", &dek).is_err());
    }

    #[test]
    fn promote_standby_rotates_active_and_keeps_old_deks_unwrappable() {
        let secret = b"dev-kek-secret-material-0000001";
        let ring = MultiVersionKeyRing::dev_ring_from_secret(secret);
        let legacy = EnvelopeCipher::from_secret(secret);
        let dek_legacy = EnvelopeCipher::generate_dek();
        let dek_v1 = EnvelopeCipher::generate_dek();
        let wrapped_legacy = legacy.wrap_dek("p1", &dek_legacy).unwrap();
        let wrapped_v1 = ring.wrap_dek("p2", &dek_v1).unwrap();

        let rotated = ring.promote_standby_key("kms-kek-v2").unwrap();
        assert_eq!(rotated.active_kek_id(), "kms-kek-v2");
        assert_eq!(rotated.previous_kek_ids(), vec!["local-kek-v1".to_string()]);
        assert!(rotated.standby_kek_ids().is_empty());
        assert_eq!(
            rotated.unwrap_dek("p1", &wrapped_legacy).unwrap(),
            dek_legacy
        );
        assert_eq!(rotated.unwrap_dek("p2", &wrapped_v1).unwrap(), dek_v1);

        let dek_v2 = EnvelopeCipher::generate_dek();
        let wrapped_v2 = rotated.wrap_dek("p3", &dek_v2).unwrap();
        assert!(wrapped_v2.starts_with("kek:kms-kek-v2:enc:v1:"));
        assert_eq!(rotated.unwrap_dek("p3", &wrapped_v2).unwrap(), dek_v2);
        // A non-rotated replica still holding kms-kek-v2 as standby can unwrap it.
        assert_eq!(ring.unwrap_dek("p3", &wrapped_v2).unwrap(), dek_v2);

        // Trait-object rotation path + idempotent re-promotion + roll-back to previous.
        let kp: Arc<dyn KeyProvider> = Arc::new(ring.clone());
        let promoted = kp.promote_provisioned_kek("kms-kek-v2").unwrap();
        assert_eq!(promoted.active_kek_id(), "kms-kek-v2");
        assert_eq!(promoted.unwrap_dek("p2", &wrapped_v1).unwrap(), dek_v1);
        assert_eq!(
            rotated
                .promote_standby_key("kms-kek-v2")
                .unwrap()
                .active_kek_id(),
            "kms-kek-v2"
        );
        let rolled_back = rotated.promote_standby_key("local-kek-v1").unwrap();
        assert_eq!(rolled_back.active_kek_id(), "local-kek-v1");
        assert_eq!(rolled_back.unwrap_dek("p3", &wrapped_v2).unwrap(), dek_v2);

        // Unknown kid is not provisioned; default trait impl refuses promotion.
        let err = ring.promote_standby_key("kms-kek-v9").err().unwrap();
        assert!(err.contains("kek_not_provisioned"));
        let bare: Arc<dyn KeyProvider> = Arc::new(EnvelopeCipher::from_secret(secret));
        assert!(bare.promote_provisioned_kek("kms-kek-v2").is_err());
        assert_eq!(bare.provisioned_kek_ids(), vec!["local-kek-v1".to_string()]);
    }

    #[test]
    fn ring_missing_kms_kek_v2_fails_closed_on_rotated_deks() {
        let secret = b"dev-kek-secret-material-0000001";
        let rotated = MultiVersionKeyRing::dev_ring_from_secret(secret)
            .promote_standby_key("kms-kek-v2")
            .unwrap();
        let dek = EnvelopeCipher::generate_dek();
        let wrapped_v2 = rotated.wrap_dek("p1", &dek).unwrap();

        // Rebooted with only the original local KEK (no standby / previous kms-kek-v2).
        let missing = MultiVersionKeyRing::new("local-kek-v1", secret);
        assert!(!missing.has_kek_id("kms-kek-v2"));
        let err = missing.unwrap_dek("p1", &wrapped_v2).err().unwrap();
        assert!(err.contains("Unknown KEK version 'kms-kek-v2'"));
        // Same kid but wrong material also fails (AEAD).
        let wrong = MultiVersionKeyRing::new("local-kek-v1", secret)
            .with_previous_key("kms-kek-v2", b"not-the-derived-secret");
        assert!(wrong.unwrap_dek("p1", &wrapped_v2).is_err());
    }

    #[test]
    fn from_env_lookup_parses_rings_and_rejects_malformed_lists() {
        use std::collections::HashMap;
        let fallback = b"fallback-kek-secret-000000000001";
        let env = |pairs: &[(&str, &str)]| {
            let m: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| m.get(k).cloned()
        };

        // Synthetic default: local-kek-v1 from fallback + derived kms-kek-v2 standby.
        let ring = MultiVersionKeyRing::from_env_lookup(env(&[]), fallback, true).unwrap();
        assert_eq!(ring.active_kek_id(), "local-kek-v1");
        let dev = MultiVersionKeyRing::dev_ring_from_secret(fallback);
        let dek = EnvelopeCipher::generate_dek();
        let w = dev.wrap_dek_with_kek_id("kms-kek-v2", "p1", &dek).unwrap();
        assert_eq!(ring.unwrap_dek("p1", &w).unwrap(), dek);
        let legacy = EnvelopeCipher::from_secret(fallback)
            .wrap_dek("p1", &dek)
            .unwrap();
        assert_eq!(ring.unwrap_dek("p1", &legacy).unwrap(), dek);

        // Non-synthetic: no implicit standby.
        let live = MultiVersionKeyRing::from_env_lookup(env(&[]), fallback, false).unwrap();
        assert!(!live.has_kek_id("kms-kek-v2"));

        // Explicit env ring.
        let ring = MultiVersionKeyRing::from_env_lookup(
            env(&[
                ("NEXTEHR_MASTER_KEK_ID", "kms-kek-v3"),
                ("NEXTEHR_MASTER_KEK", "master-secret"),
                (
                    "NEXTEHR_PREVIOUS_KEKS",
                    " local-kek-v1=old-secret , kek-v0=older ",
                ),
                ("NEXTEHR_STANDBY_KEKS", "kms-kek-v4=next-secret"),
            ]),
            fallback,
            true,
        )
        .unwrap();
        assert_eq!(ring.active_kek_id(), "kms-kek-v3");
        assert!(ring.has_kek_id("local-kek-v1") && ring.has_kek_id("kek-v0"));
        assert!(ring.has_kek_id("kms-kek-v4"));
        assert!(
            !ring.has_kek_id("kms-kek-v2"),
            "explicit standby list suppresses default"
        );
        let old = VersionedLocalKeyProvider::new("local-kek-v1", b"old-secret")
            .wrap_dek("p1", &dek)
            .unwrap();
        assert_eq!(ring.unwrap_dek("p1", &old).unwrap(), dek);

        for bad in [
            "local-kek-v1",
            "=secret",
            "kid=",
            "a=1,,b=2",
            "a=1,a=2",
            "bad:kid=1",
        ] {
            assert!(
                MultiVersionKeyRing::from_env_lookup(
                    env(&[("NEXTEHR_PREVIOUS_KEKS", bad)]),
                    fallback,
                    true
                )
                .is_err(),
                "previous list {bad:?} must be rejected"
            );
            assert!(
                MultiVersionKeyRing::from_env_lookup(
                    env(&[("NEXTEHR_STANDBY_KEKS", bad)]),
                    fallback,
                    true
                )
                .is_err(),
                "standby list {bad:?} must be rejected"
            );
        }
        // Active kid duplicated in previous list, or invalid active kid.
        assert!(
            MultiVersionKeyRing::from_env_lookup(
                env(&[("NEXTEHR_PREVIOUS_KEKS", "local-kek-v1=x")]),
                fallback,
                true
            )
            .is_err()
        );
        assert!(
            MultiVersionKeyRing::from_env_lookup(
                env(&[("NEXTEHR_MASTER_KEK_ID", "bad:id")]),
                fallback,
                true
            )
            .is_err()
        );
    }
}
