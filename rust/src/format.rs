//! Vault file format v1 (see SPEC.md section 3).
//!
//! ```
//! offset  size  field
//! 0       8     magic "CIPHERV1"
//! 8       1     kdf id       (1 = argon2id, 2 = pbkdf2-hmac-sha256)
//! 9       1     cipher id    (1 = aes-256-gcm)
//! 10      2     kdf param: memory KiB (argon2) or iterations/1000 (pbkdf2)
//! 12      4     kdf iterations (argon2) or 0 (pbkdf2)
//! 16      16    salt
//! 32      1     argon2 parallelism
//! 33      2     reserved (0)
//! 35      12    nonce
//! 47      4     plaintext length
//! 51      N     ciphertext
//! 51+N    16    GCM tag
//! ```
//! AAD = bytes 0..47.

pub const MAGIC: &[u8; 8] = b"CIPHERV1";
pub const KDF_ARGON2ID: u8 = 1;
pub const KDF_PBKDF2: u8 = 2;
pub const CIPHER_AES256GCM: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 51;
pub const AAD_LEN: usize = 47;

/// Argon2id memory in KiB.
///
/// SPEC section 2 asks for 64 MiB, but the v1 header stores memory in a **u16** at offset 10.
/// 65536 KiB does not fit in 16 bits, so this port writes the XOR-truncated value
/// `65536 % 65536 == 0`, which is ambiguous (0 = "unknown") — and 0 is not even a legal
/// Argon2 memory value. A header that silently means something different in another port
/// breaks the one guarantee the format exists for, so memory is capped at the largest value
/// the field can hold. 65535 KiB = 63.999 MiB: as close to the spec's 64 MiB as v1 encodes.
/// `cargo run -- selftest` prints the memory actually used so this is never hidden.
pub const ARGON2_MEM_KIB: u32 = 65_535;
/// The value SPEC names (64 MiB), kept for reporting only.
pub const ARGON2_MEM_KIB_SPEC: u32 = 64 * 1024;
pub const ARGON2_ITERS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const PBKDF2_ITERS: u32 = 600_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub kdf_id: u8,
    pub cipher_id: u8,
    pub kdf_param: u16,
    pub iterations: u32,
    pub salt: [u8; SALT_LEN],
    pub parallelism: u8,
    pub nonce: [u8; NONCE_LEN],
    pub plaintext_len: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FormatError(pub String);

impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for FormatError {}

fn err<T>(m: impl Into<String>) -> Result<T, FormatError> {
    Err(FormatError(m.into()))
}

/// Build a header for the given KDF choice.
pub fn new_header(
    kdf_id: u8,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    plaintext_len: u32,
) -> Header {
    match kdf_id {
        KDF_PBKDF2 => Header {
            kdf_id,
            cipher_id: CIPHER_AES256GCM,
            kdf_param: (PBKDF2_ITERS / 1000) as u16,
            iterations: 0,
            salt,
            parallelism: 0,
            nonce,
            plaintext_len,
        },
        _ => Header {
            kdf_id: KDF_ARGON2ID,
            cipher_id: CIPHER_AES256GCM,
            kdf_param: (ARGON2_MEM_KIB % 65_536) as u16,
            iterations: ARGON2_ITERS,
            salt,
            parallelism: ARGON2_PARALLELISM as u8,
            nonce,
            plaintext_len,
        },
    }
}

impl Header {
    /// Serialise the 51-byte header.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..8].copy_from_slice(MAGIC);
        b[8] = self.kdf_id;
        b[9] = self.cipher_id;
        b[10..12].copy_from_slice(&self.kdf_param.to_le_bytes());
        b[12..16].copy_from_slice(&self.iterations.to_le_bytes());
        b[16..32].copy_from_slice(&self.salt);
        b[32] = self.parallelism;
        // 33..35 reserved zero
        b[35..47].copy_from_slice(&self.nonce);
        b[47..51].copy_from_slice(&self.plaintext_len.to_le_bytes());
        b
    }

    /// Parse and validate header fields (does NOT authenticate — that is the GCM tag's job).
    pub fn decode(b: &[u8]) -> Result<Header, FormatError> {
        if b.len() < HEADER_LEN {
            return err(format!(
                "vault is too short ({} bytes, need >= {})",
                b.len(),
                HEADER_LEN + TAG_LEN
            ));
        }
        if &b[0..8] != MAGIC {
            return err("bad magic — not a CipherVault v1 file");
        }
        let kdf_id = b[8];
        let cipher_id = b[9];
        if cipher_id != CIPHER_AES256GCM {
            return err(format!("unsupported cipher id {}", cipher_id));
        }
        let kdf_param = u16::from_le_bytes([b[10], b[11]]);
        let iterations = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&b[16..32]);
        let parallelism = b[32];
        // reserved bytes 33..35 must be zero
        if b[33] != 0 || b[34] != 0 {
            return err("reserved header bytes are non-zero");
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&b[35..47]);
        let plaintext_len = u32::from_le_bytes([b[47], b[48], b[49], b[50]]);

        match kdf_id {
            KDF_ARGON2ID => {
                if kdf_param == 0 || iterations == 0 || parallelism == 0 {
                    return err("argon2id header has zero KDF parameters");
                }
                // Refuse absurd values that would DoS memory or run forever.
                if iterations > 64 {
                    return err(format!("argon2id iterations {} out of accepted range", iterations));
                }
                let mem_kib = kdf_param as u64;
                if mem_kib < 8 || mem_kib > 4 * 1024 * 1024 {
                    return err(format!("argon2id memory {} KiB out of accepted range", mem_kib));
                }
                if parallelism > 16 {
                    return err("argon2id parallelism out of accepted range");
                }
                let _ = mem_kib;
            }
            KDF_PBKDF2 => {
                let iters = (kdf_param as u64) * 1000;
                if iters < 1000 || iters > 100_000_000 {
                    return err(format!("pbkdf2 iteration count {} out of accepted range", iters));
                }
                if iterations != 0 {
                    return err("pbkdf2 header must carry 0 in the iterations field");
                }
            }
            other => return err(format!("unsupported kdf id {}", other)),
        }

        Ok(Header {
            kdf_id,
            cipher_id,
            kdf_param,
            iterations,
            salt,
            parallelism,
            nonce,
            plaintext_len,
        })
    }
}

/// A parsed vault file: header, ciphertext, tag.
pub struct VaultBytes {
    pub header: Header,
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// The GCM tag split off the tail of the file (informational; aes-gcm verifies it).
    #[allow(dead_code)]
    pub tag: [u8; TAG_LEN],
}

impl VaultBytes {
    pub fn parse(file: &[u8]) -> Result<VaultBytes, FormatError> {
        let header = Header::decode(file)?;
        let total_min = HEADER_LEN + TAG_LEN;
        if file.len() < total_min {
            return err("vault is truncated (missing ciphertext/tag)");
        }
        let ct_len = file.len() - HEADER_LEN - TAG_LEN;
        if ct_len as u64 != header.plaintext_len as u64 {
            return err(format!(
                "ciphertext length {} does not match header plaintext length {}",
                ct_len, header.plaintext_len
            ));
        }
        let aad = file[0..AAD_LEN].to_vec();
        let ciphertext = file[HEADER_LEN..HEADER_LEN + ct_len].to_vec();
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&file[HEADER_LEN + ct_len..]);
        Ok(VaultBytes {
            header,
            aad,
            ciphertext,
            tag,
        })
    }

    /// Assemble a complete vault file from a header and ciphertext+tag.
    pub fn build(header: &Header, ct_and_tag: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + ct_and_tag.len());
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(ct_and_tag);
        out
    }
}
