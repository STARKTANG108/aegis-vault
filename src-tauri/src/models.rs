use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Login,
    Finance,
    DevKey,
    Social,
    Note,
    Other,
}

impl Default for Category {
    fn default() -> Self {
        Self::Login
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdfTier {
    /// 64 MiB, 4 iterations, 4 lanes (~0.35s on Apple Silicon)
    Standard,
    /// 128 MiB, 4 iterations, 4 lanes (~0.7s on Apple Silicon — Recommended)
    High,
    /// 256 MiB, 6 iterations, 4 lanes (~1.8s on Apple Silicon — Paranoid)
    Paranoid,
}

impl KdfTier {
    pub fn params(self) -> (u32, u32, u32) {
        match self {
            Self::Standard => (65_536, 4, 4),
            Self::High => (131_072, 4, 4),
            Self::Paranoid => (262_144, 6, 4),
        }
    }

    pub fn from_kib(m_kib: u32) -> &'static str {
        if m_kib >= 262_144 {
            "极高安全（Paranoid · 256 MiB）"
        } else if m_kib >= 131_072 {
            "旗舰安全（High · 128 MiB）"
        } else {
            "标准安全（Standard · 64 MiB）"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryItem {
    pub password: String,
    pub changed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    #[zeroize(skip)]
    pub category: Category,
    pub tags: Vec<String>,
    #[zeroize(skip)]
    pub favorite: bool,
    #[zeroize(skip)]
    pub created_at: i64,
    #[zeroize(skip)]
    pub updated_at: i64,
    pub password_history: Vec<PasswordHistoryItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    #[zeroize(skip)]
    pub schema_version: u32,
    pub vault_name: String,
    #[zeroize(skip)]
    pub created_at: i64,
    #[zeroize(skip)]
    pub updated_at: i64,
    #[zeroize(skip)]
    pub auto_lock_minutes: u32,
    #[zeroize(skip)]
    pub clipboard_clear_secs: u32,
    pub entries: Vec<VaultEntry>,
}

/// Non-sensitive metadata sent to UI list (ZERO passwords or notes exposed in list queries).
#[derive(Debug, Clone, Serialize)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub category: Category,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub password_len: usize,
    pub strength_score: u8,
    pub strength_label: String,
    pub entropy_bits: f64,
    pub is_reused: bool,
    pub has_notes: bool,
}

/// Single-entry decrypted secret returned strictly on-demand when viewing/editing an entry.
#[derive(Debug, Clone, Serialize)]
pub struct EntrySecret {
    pub id: String,
    pub password: String,
    pub notes: String,
    pub password_history: Vec<PasswordHistoryItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertEntryInput {
    pub id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category: Category,
    pub tags: Vec<String>,
    pub favorite: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultOverview {
    pub vault_name: String,
    pub vault_path: String,
    pub file_size_bytes: u64,
    pub kdf_summary: String,
    pub kdf_tier_label: String,
    pub cipher_summary: String,
    pub uses_keyfile: bool,
    pub auto_lock_minutes: u32,
    pub clipboard_clear_secs: u32,
    pub total_entries: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub strong_count: usize,
    pub avg_entropy_bits: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultProbeInfo {
    pub exists: bool,
    pub path: String,
    pub uses_keyfile: bool,
    pub kdf_summary: String,
    pub file_size_bytes: u64,
}
