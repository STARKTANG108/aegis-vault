use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"AEGISV01";
pub const FORMAT_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 78; // 8 + 1 + 1 + 4 + 4 + 4 + 32 + 24
pub const INNER_NONCE_LEN: usize = 12;
pub const PADDING_BLOCK_SIZE: usize = 4096;

pub const FLAG_KEYFILE: u8 = 0x01;
pub const FLAG_CASCADED_DUAL_AEAD: u8 = 0x02;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("文件格式无效或不是 AegisVault 保险库文件")]
    InvalidMagic,
    #[error("不支持的保险库格式版本: v{0}")]
    UnsupportedVersion(u8),
    #[error("保险库文件头损坏或不完整")]
    TruncatedHeader,
    #[error("KDF 参数超出安全校验范围")]
    InvalidKdfParams,
    #[error("解密后的载荷填充校验失败")]
    InvalidPadding,
}

#[derive(Debug, Clone)]
pub struct VaultHeader {
    pub version: u8,
    pub flags: u8,
    pub argon_m_kib: u32,
    pub argon_t_cost: u32,
    pub argon_p_cost: u32,
    pub salt: [u8; 32],
    pub outer_nonce: [u8; 24],
}

impl VaultHeader {
    pub fn new(m_kib: u32, t_cost: u32, p_cost: u32, uses_keyfile: bool) -> Self {
        let mut salt = [0u8; 32];
        let mut outer_nonce = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut outer_nonce);
        let mut flags = FLAG_CASCADED_DUAL_AEAD;
        if uses_keyfile {
            flags |= FLAG_KEYFILE;
        }
        Self {
            version: FORMAT_VERSION,
            flags,
            argon_m_kib: m_kib,
            argon_t_cost: t_cost,
            argon_p_cost: p_cost,
            salt,
            outer_nonce,
        }
    }

    pub fn uses_keyfile(&self) -> bool {
        (self.flags & FLAG_KEYFILE) != 0
    }

    pub fn refresh_outer_nonce(&mut self) {
        OsRng.fill_bytes(&mut self.outer_nonce);
    }

    pub fn refresh_salt_and_nonce(&mut self) {
        OsRng.fill_bytes(&mut self.salt);
        OsRng.fill_bytes(&mut self.outer_nonce);
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..8].copy_from_slice(MAGIC);
        buf[8] = self.version;
        buf[9] = self.flags;
        buf[10..14].copy_from_slice(&self.argon_m_kib.to_le_bytes());
        buf[14..18].copy_from_slice(&self.argon_t_cost.to_le_bytes());
        buf[18..22].copy_from_slice(&self.argon_p_cost.to_le_bytes());
        buf[22..54].copy_from_slice(&self.salt);
        buf[54..78].copy_from_slice(&self.outer_nonce);
        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, FormatError> {
        if data.len() < HEADER_LEN {
            return Err(FormatError::TruncatedHeader);
        }
        if &data[0..8] != MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        let version = data[8];
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let flags = data[9];
        let argon_m_kib = u32::from_le_bytes(data[10..14].try_into().unwrap());
        let argon_t_cost = u32::from_le_bytes(data[14..18].try_into().unwrap());
        let argon_p_cost = u32::from_le_bytes(data[18..22].try_into().unwrap());

        // Prevent crafted DoS vault files with absurd memory/time parameters
        if !(8_192..=1_048_576).contains(&argon_m_kib)
            || !(1..=32).contains(&argon_t_cost)
            || !(1..=16).contains(&argon_p_cost)
        {
            return Err(FormatError::InvalidKdfParams);
        }

        let mut salt = [0u8; 32];
        let mut outer_nonce = [0u8; 24];
        salt.copy_from_slice(&data[22..54]);
        outer_nonce.copy_from_slice(&data[54..78]);

        Ok(Self {
            version,
            flags,
            argon_m_kib,
            argon_t_cost,
            argon_p_cost,
            salt,
            outer_nonce,
        })
    }

    pub fn kdf_summary(&self) -> String {
        format!(
            "Argon2id · {} MiB · {} 轮 · {} 线程",
            self.argon_m_kib / 1024,
            self.argon_t_cost,
            self.argon_p_cost
        )
    }
}

/// Pads plaintext with `[len: u32 LE][plaintext][random_bytes]` to multiples of 4 KiB
/// so exact vault entry count and payload size remain hidden on disk.
pub fn pad_plaintext(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let raw_len = 4 + plaintext.len();
    let padded_len = ((raw_len + PADDING_BLOCK_SIZE - 1) / PADDING_BLOCK_SIZE) * PADDING_BLOCK_SIZE;
    let mut out = Zeroizing::new(vec![0u8; padded_len]);
    let len_u32 = u32::try_from(plaintext.len()).expect("vault payload exceeds 4 GiB");
    out[0..4].copy_from_slice(&len_u32.to_le_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    if padded_len > raw_len {
        OsRng.fill_bytes(&mut out[raw_len..padded_len]);
    }
    out
}

pub fn unpad_plaintext(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, FormatError> {
    if padded.len() < 4 || padded.len() % PADDING_BLOCK_SIZE != 0 {
        return Err(FormatError::InvalidPadding);
    }
    let len = u32::from_le_bytes(padded[0..4].try_into().unwrap()) as usize;
    if 4 + len > padded.len() {
        return Err(FormatError::InvalidPadding);
    }
    Ok(Zeroizing::new(padded[4..4 + len].to_vec()))
}
