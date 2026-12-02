//! Cryptography: Argon2id (or PBKDF2-HMAC-SHA256 fallback) key derivation and
//! AES-256-GCM authenticated encryption, via the RustCrypto crates.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::format::{self, Header, KDF_ARGON2ID, KDF_PBKDF2, NONCE_LEN, SALT_LEN};

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug)]
pub enum CryptoError {
    Random(String),
    Kdf(String),
    /// The GCM tag did not validate: wrong password, or the file was tampered with.
    AuthFailed,
    Encrypt(String),
    RfcTooLarge,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Random(e) => write!(f, "CSPRNG failure: {}", e),
            CryptoError::Kdf(e) => write!(f, "key derivation failed: {}", e),
            CryptoError::AuthFailed => write!(
                f,
                "authentication failed — wrong master password, or the vault file has been modified"
            ),
            CryptoError::Encrypt(e) => write!(f, "encryption failed: {}", e),
            CryptoError::RfcTooLarge => write!(f, "vault plaintext exceeds 4 GiB format limit"),
        }
    }
}
impl std::error::Error for CryptoError {}

/// Fill a buffer from the OS CSPRNG (getrandom -> CryptGenRandom / BCryptGenRandom on Windows).
pub fn random_bytes(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|e| CryptoError::Random(e.to_string()))
}

pub fn fresh_salt() -> Result<[u8; SALT_LEN], CryptoError> {
    let mut s = [0u8; SALT_LEN];
    random_bytes(&mut s)?;
    Ok(s)
}

/// 12 fresh random bytes. Never derive a nonce from a counter or the salt.
pub fn fresh_nonce() -> Result<[u8; NONCE_LEN], CryptoError> {
    let mut n = [0u8; NONCE_LEN];
    random_bytes(&mut n)?;
    Ok(n)
}

/// Interpret the header's 16-bit memory field. A conforming v1 producer stores
/// `min(mem_kib, 65535)`; 0 is never legal (Argon2 itself rejects it).
pub fn effective_argon2_mem(param: u16) -> u32 {
    param as u32
}

/// Derive the 256-bit AES key from the master password and the header's KDF parameters.
/// The returned key is zeroized on drop.
pub fn derive_key(password: &[u8], header: &Header) -> Result<Key, CryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    match header.kdf_id {
        KDF_ARGON2ID => {
            // m_cost in KiB, as stored in the header's u16 (see format::ARGON2_MEM_KIB).
            let mem_kib = effective_argon2_mem(header.kdf_param);
            let params = Params::new(
                mem_kib,
                header.iterations,       // t_cost
                header.parallelism as u32,
                Some(32),
            )
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
            let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            a2.hash_password_into(password, &header.salt, key.as_mut())
                .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        }
        KDF_PBKDF2 => {
            let iters = (header.kdf_param as u32) * 1000;
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, &header.salt, iters, key.as_mut());
        }
        other => return Err(CryptoError::Kdf(format!("unsupported kdf id {}", other))),
    }
    Ok(key)
}

/// Encrypt a plaintext under `key`, authenticating `aad` (the 47-byte header prefix).
/// Returns ciphertext||tag (GCM tag appended by the aes-gcm crate).
pub fn seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let n = Nonce::from_slice(nonce);
    cipher
        .encrypt(n, Payload { msg: plaintext, aad })
        .map_err(|e| CryptoError::Encrypt(e.to_string()))
}

/// Decrypt and verify. Returns `AuthFailed` (never a panic) when the tag does not match.
pub fn open(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], ct_and_tag: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let n = Nonce::from_slice(nonce);
    let pt = cipher
        .decrypt(n, Payload { msg: ct_and_tag, aad })
        .map_err(|_| CryptoError::AuthFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Encrypt an arbitrary plaintext into a complete v1 vault byte image.
/// `kdf_id` selects argon2id (1, default) or the pbkdf2 fallback (2).
pub fn seal_vault(password: &[u8], plaintext: &[u8], kdf_id: u8) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() > u32::MAX as usize {
        return Err(CryptoError::RfcTooLarge);
    }
    let salt = fresh_salt()?;
    let nonce = fresh_nonce()?;
    let header = format::new_header(kdf_id, salt, nonce, plaintext.len() as u32);
    let header_bytes = header.encode();
    let aad = &header_bytes[0..format::AAD_LEN];
    let key = derive_key(password, &header)?;
    let ct_and_tag = seal(&key, &header.nonce, aad, plaintext)?;
    Ok(format::VaultBytes::build(&header, &ct_and_tag))
}

/// Open a complete v1 vault byte image. Returns the plaintext JSON (zeroized on drop)
/// along with the parsed header.
pub fn open_vault(password: &[u8], file: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Header), (CryptoError, Option<Header>)> {
    let vb = match format::VaultBytes::parse(file) {
        Ok(v) => v,
        Err(e) => return Err((CryptoError::Kdf(format!("malformed vault: {}", e)), None)),
    };
    let key = match derive_key(password, &vb.header) {
        Ok(k) => k,
        Err(e) => return Err((e, Some(vb.header))),
    };
    // aes-gcm expects ciphertext||tag as one buffer.
    let mut ct_and_tag = vb.ciphertext;
    ct_and_tag.extend_from_slice(&vb.tag);
    match open(&key, &vb.header.nonce, &vb.aad, &ct_and_tag) {
        Ok(pt) => Ok((pt, vb.header)),
        Err(e) => Err((e, Some(vb.header))),
    }
}

