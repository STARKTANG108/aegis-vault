use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::State;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::clipboard::ClipboardGuard;
use crate::crypto::cipher::{decrypt_vault, derive_vault_keys, encrypt_with_keys, VaultKeys};
use crate::crypto::format::VaultHeader;
use crate::crypto::generator::{analyze_password, generate_secret, GeneratedSecret, GeneratorOptions, PasswordStrength};
use crate::crypto::storage::{atomic_write_secure, default_vault_path, generate_keyfile};
use crate::models::{
    EntrySecret, EntrySummary, KdfTier, PasswordHistoryItem, UpsertEntryInput, VaultEntry,
    VaultOverview, VaultPayload, VaultProbeInfo,
};

pub struct UnlockedVault {
    pub path: PathBuf,
    pub header: VaultHeader,
    pub keys: VaultKeys,
    pub payload: VaultPayload,
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        // VaultKeys & VaultPayload both implement ZeroizeOnDrop; explicitly wipe header salt/nonce too
        self.header.salt.zeroize();
        self.header.outer_nonce.zeroize();
    }
}

pub struct AppState {
    pub vault: Mutex<Option<UnlockedVault>>,
    pub clipboard: ClipboardGuard,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            vault: Mutex::new(None),
            clipboard: ClipboardGuard::default(),
        }
    }
}

fn read_optional_keyfile(path: Option<String>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match path {
        Some(p) if !p.trim().is_empty() => {
            let bytes = fs::read(p.trim()).map_err(|e| format!("无法读取 Keyfile: {e}"))?;
            Ok(Some(Zeroizing::new(bytes)))
        }
        _ => Ok(None),
    }
}

fn persist_unlocked(v: &mut UnlockedVault) -> Result<(), String> {
    v.payload.updated_at = Utc::now().timestamp();
    let json = Zeroizing::new(
        serde_json::to_vec(&v.payload).map_err(|e| format!("序列化保险库失败: {e}"))?,
    );
    let encrypted =
        encrypt_with_keys(&v.keys, &mut v.header, &json).map_err(|e| e.to_string())?;
    atomic_write_secure(&v.path, &encrypted).map_err(|e| e.to_string())?;
    Ok(())
}

fn compute_overview(v: &UnlockedVault) -> VaultOverview {
    let mut pw_counts: HashMap<[u8; 32], usize> = HashMap::new();
    for e in &v.payload.entries {
        if !e.password.is_empty() {
            let h = *blake3::hash(e.password.as_bytes()).as_bytes();
            *pw_counts.entry(h).or_insert(0) += 1;
        }
    }

    let mut weak_count = 0usize;
    let mut reused_count = 0usize;
    let mut strong_count = 0usize;
    let mut entropy_sum = 0.0f64;
    let mut pw_entries = 0usize;

    for e in &v.payload.entries {
        if !e.password.is_empty() {
            pw_entries += 1;
            let st = analyze_password(&e.password);
            entropy_sum += st.entropy_bits;
            if st.score < 55 {
                weak_count += 1;
            } else if st.score >= 78 {
                strong_count += 1;
            }
            let h = *blake3::hash(e.password.as_bytes()).as_bytes();
            if pw_counts.get(&h).copied().unwrap_or(0) > 1 {
                reused_count += 1;
            }
        }
    }

    let file_size_bytes = fs::metadata(&v.path).map(|m| m.len()).unwrap_or(0);
    VaultOverview {
        vault_name: v.payload.vault_name.clone(),
        vault_path: v.path.display().to_string(),
        file_size_bytes,
        kdf_summary: v.header.kdf_summary(),
        kdf_tier_label: KdfTier::from_kib(v.header.argon_m_kib).to_string(),
        cipher_summary: "XChaCha20-Poly1305 + AES-256-GCM 级联双认证加密".to_string(),
        uses_keyfile: v.header.uses_keyfile(),
        auto_lock_minutes: v.payload.auto_lock_minutes,
        clipboard_clear_secs: v.payload.clipboard_clear_secs,
        total_entries: v.payload.entries.len(),
        weak_count,
        reused_count,
        strong_count,
        avg_entropy_bits: if pw_entries > 0 {
            ((entropy_sum / pw_entries as f64) * 10.0).round() / 10.0
        } else {
            0.0
        },
    }
}

#[tauri::command]
pub fn probe_vault(path: Option<String>) -> Result<VaultProbeInfo, String> {
    let target = match path {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
        _ => default_vault_path().map_err(|e| e.to_string())?,
    };
    if !target.exists() {
        return Ok(VaultProbeInfo {
            exists: false,
            path: target.display().to_string(),
            uses_keyfile: false,
            kdf_summary: String::new(),
            file_size_bytes: 0,
        });
    }
    let meta = fs::metadata(&target).map_err(|e| format!("读取保险库信息失败: {e}"))?;
    let bytes = fs::read(&target).map_err(|e| format!("读取保险库文件头失败: {e}"))?;
    let hdr = VaultHeader::from_bytes(&bytes).map_err(|e| e.to_string())?;
    Ok(VaultProbeInfo {
        exists: true,
        path: target.display().to_string(),
        uses_keyfile: hdr.uses_keyfile(),
        kdf_summary: hdr.kdf_summary(),
        file_size_bytes: meta.len(),
    })
}

#[tauri::command]
pub fn create_keyfile(path: String) -> Result<String, String> {
    let p = PathBuf::from(path.trim());
    generate_keyfile(&p).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn create_vault(
    state: State<'_, AppState>,
    vault_name: String,
    master_password: String,
    kdf_tier: KdfTier,
    vault_path: Option<String>,
    keyfile_path: Option<String>,
) -> Result<VaultOverview, String> {
    let pw = Zeroizing::new(master_password);
    if pw.chars().count() < 10 {
        return Err("为保障旗舰级安全，主密码长度请至少设置 10 位以上".to_string());
    }

    let target = match vault_path {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
        _ => default_vault_path().map_err(|e| e.to_string())?,
    };

    let kf = read_optional_keyfile(keyfile_path)?;
    let (m_kib, t_cost, p_cost) = kdf_tier.params();
    let header = VaultHeader::new(m_kib, t_cost, p_cost, kf.is_some());
    let keys = derive_vault_keys(pw.as_bytes(), kf.as_deref().map(|v| v.as_slice()), &header)
        .map_err(|e| e.to_string())?;

    let now = Utc::now().timestamp();
    let payload = VaultPayload {
        schema_version: 1,
        vault_name: if vault_name.trim().is_empty() {
            "我的个人保险库".to_string()
        } else {
            vault_name.trim().to_string()
        },
        created_at: now,
        updated_at: now,
        auto_lock_minutes: 5,
        clipboard_clear_secs: 20,
        entries: Vec::new(),
    };

    let mut unlocked = UnlockedVault {
        path: target,
        header,
        keys,
        payload,
    };
    persist_unlocked(&mut unlocked)?;
    let overview = compute_overview(&unlocked);

    let mut guard = state.vault.lock().unwrap();
    *guard = Some(unlocked);
    Ok(overview)
}

#[tauri::command]
pub fn unlock_vault(
    state: State<'_, AppState>,
    master_password: String,
    vault_path: Option<String>,
    keyfile_path: Option<String>,
) -> Result<VaultOverview, String> {
    let pw = Zeroizing::new(master_password);
    let target = match vault_path {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
        _ => default_vault_path().map_err(|e| e.to_string())?,
    };
    if !target.exists() {
        return Err("未找到指定路径的保险库文件".to_string());
    }
    let blob = fs::read(&target).map_err(|e| format!("读取保险库失败: {e}"))?;
    let kf = read_optional_keyfile(keyfile_path)?;

    let (header, keys, plaintext) =
        decrypt_vault(&blob, pw.as_bytes(), kf.as_deref().map(|v| v.as_slice()))
            .map_err(|e| e.to_string())?;
    let payload: VaultPayload =
        serde_json::from_slice(&plaintext).map_err(|e| format!("保险库数据结构解析失败: {e}"))?;

    let unlocked = UnlockedVault {
        path: target,
        header,
        keys,
        payload,
    };
    let overview = compute_overview(&unlocked);

    let mut guard = state.vault.lock().unwrap();
    *guard = Some(unlocked);
    Ok(overview)
}

#[tauri::command]
pub fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    state.clipboard.clear_now();
    let mut guard = state.vault.lock().unwrap();
    // Dropping UnlockedVault automatically runs ZeroizeOnDrop on all keys & entries!
    *guard = None;
    Ok(())
}

#[tauri::command]
pub fn get_overview(state: State<'_, AppState>) -> Result<VaultOverview, String> {
    let guard = state.vault.lock().unwrap();
    let v = guard.as_ref().ok_or("保险库已锁定，请先解锁")?;
    Ok(compute_overview(v))
}

#[tauri::command]
pub fn list_entries(state: State<'_, AppState>) -> Result<Vec<EntrySummary>, String> {
    let guard = state.vault.lock().unwrap();
    let v = guard.as_ref().ok_or("保险库已锁定")?;

    let mut pw_counts: HashMap<[u8; 32], usize> = HashMap::new();
    for e in &v.payload.entries {
        if !e.password.is_empty() {
            let h = *blake3::hash(e.password.as_bytes()).as_bytes();
            *pw_counts.entry(h).or_insert(0) += 1;
        }
    }

    let mut summaries: Vec<EntrySummary> = v
        .payload
        .entries
        .iter()
        .map(|e| {
            let st = analyze_password(&e.password);
            let is_reused = if e.password.is_empty() {
                false
            } else {
                let h = *blake3::hash(e.password.as_bytes()).as_bytes();
                pw_counts.get(&h).copied().unwrap_or(0) > 1
            };
            EntrySummary {
                id: e.id.clone(),
                title: e.title.clone(),
                username: e.username.clone(),
                url: e.url.clone(),
                category: e.category,
                tags: e.tags.clone(),
                favorite: e.favorite,
                created_at: e.created_at,
                updated_at: e.updated_at,
                password_len: e.password.chars().count(),
                strength_score: st.score,
                strength_label: st.label,
                entropy_bits: st.entropy_bits,
                is_reused,
                has_notes: !e.notes.trim().is_empty(),
            }
        })
        .collect();

    summaries.sort_by(|a, b| b.favorite.cmp(&a.favorite).then(b.updated_at.cmp(&a.updated_at)));
    Ok(summaries)
}

#[tauri::command]
pub fn get_entry_secret(state: State<'_, AppState>, id: String) -> Result<EntrySecret, String> {
    let guard = state.vault.lock().unwrap();
    let v = guard.as_ref().ok_or("保险库已锁定")?;
    let entry = v
        .payload
        .entries
        .iter()
        .find(|e| e.id == id)
        .ok_or("未找到该密码条目")?;
    Ok(EntrySecret {
        id: entry.id.clone(),
        password: entry.password.clone(),
        notes: entry.notes.clone(),
        password_history: entry.password_history.clone(),
    })
}

#[tauri::command]
pub fn upsert_entry(
    state: State<'_, AppState>,
    input: UpsertEntryInput,
) -> Result<String, String> {
    if input.title.trim().is_empty() {
        return Err("条目标题不能为空".to_string());
    }
    let mut guard = state.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("保险库已锁定")?;
    let now = Utc::now().timestamp();

    let clean_tags: Vec<String> = input
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    let result_id = if let Some(existing_id) = input.id.filter(|s| !s.is_empty()) {
        let entry = v
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == existing_id)
            .ok_or("要更新的条目不存在")?;
        if entry.password != input.password && !entry.password.is_empty() {
            entry.password_history.insert(
                0,
                PasswordHistoryItem {
                    password: entry.password.clone(),
                    changed_at: now,
                },
            );
            entry.password_history.truncate(5);
        }
        entry.title = input.title.trim().to_string();
        entry.username = input.username.trim().to_string();
        entry.password = input.password;
        entry.url = input.url.trim().to_string();
        entry.notes = input.notes;
        entry.category = input.category;
        entry.tags = clean_tags;
        entry.favorite = input.favorite;
        entry.updated_at = now;
        existing_id
    } else {
        let new_id = Uuid::new_v4().to_string();
        v.payload.entries.push(VaultEntry {
            id: new_id.clone(),
            title: input.title.trim().to_string(),
            username: input.username.trim().to_string(),
            password: input.password,
            url: input.url.trim().to_string(),
            notes: input.notes,
            category: input.category,
            tags: clean_tags,
            favorite: input.favorite,
            created_at: now,
            updated_at: now,
            password_history: Vec::new(),
        });
        new_id
    };

    persist_unlocked(v)?;
    Ok(result_id)
}

#[tauri::command]
pub fn toggle_favorite(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let mut guard = state.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("保险库已锁定")?;
    let entry = v
        .payload
        .entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or("条目不存在")?;
    entry.favorite = !entry.favorite;
    let fav = entry.favorite;
    persist_unlocked(v)?;
    Ok(fav)
}

#[tauri::command]
pub fn delete_entry(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut guard = state.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("保险库已锁定")?;
    let before = v.payload.entries.len();
    v.payload.entries.retain(|e| e.id != id);
    if v.payload.entries.len() == before {
        return Err("条目不存在".to_string());
    }
    persist_unlocked(v)?;
    Ok(())
}

#[tauri::command]
pub fn copy_entry_field(
    state: State<'_, AppState>,
    id: String,
    field: String,
) -> Result<u32, String> {
    let (secret_val, clear_secs) = {
        let guard = state.vault.lock().unwrap();
        let v = guard.as_ref().ok_or("保险库已锁定")?;
        let entry = v
            .payload
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or("条目不存在")?;
        let val = match field.as_str() {
            "password" => entry.password.clone(),
            "username" => entry.username.clone(),
            "url" => entry.url.clone(),
            _ => return Err("不支持的字段类型".to_string()),
        };
        (Zeroizing::new(val), v.payload.clipboard_clear_secs)
    };

    state.clipboard.copy_secret(&secret_val, clear_secs)?;
    Ok(clear_secs)
}

#[tauri::command]
pub fn copy_raw_secret(state: State<'_, AppState>, value: String) -> Result<u32, String> {
    let val = Zeroizing::new(value);
    let secs = {
        let guard = state.vault.lock().unwrap();
        guard
            .as_ref()
            .map(|v| v.payload.clipboard_clear_secs)
            .unwrap_or(20)
    };
    state.clipboard.copy_secret(&val, secs)?;
    Ok(secs)
}

#[tauri::command]
pub fn clear_clipboard_now(state: State<'_, AppState>) -> Result<(), String> {
    state.clipboard.clear_now();
    Ok(())
}

#[tauri::command]
pub fn generate_password_cmd(options: GeneratorOptions) -> GeneratedSecret {
    generate_secret(options)
}

#[tauri::command]
pub fn check_password_strength(password: String) -> PasswordStrength {
    let pw = Zeroizing::new(password);
    analyze_password(&pw)
}

#[tauri::command]
pub fn update_security_settings(
    state: State<'_, AppState>,
    auto_lock_minutes: u32,
    clipboard_clear_secs: u32,
) -> Result<VaultOverview, String> {
    let mut guard = state.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("保险库已锁定")?;
    v.payload.auto_lock_minutes = auto_lock_minutes.clamp(1, 60);
    v.payload.clipboard_clear_secs = clipboard_clear_secs.clamp(5, 120);
    persist_unlocked(v)?;
    Ok(compute_overview(v))
}

#[tauri::command]
pub fn change_master_password(
    state: State<'_, AppState>,
    new_password: String,
    new_kdf_tier: KdfTier,
    new_keyfile_path: Option<String>,
) -> Result<VaultOverview, String> {
    let pw = Zeroizing::new(new_password);
    if pw.chars().count() < 10 {
        return Err("新主密码长度请至少设置 10 位以上".to_string());
    }
    let kf = read_optional_keyfile(new_keyfile_path)?;
    let (m_kib, t_cost, p_cost) = new_kdf_tier.params();

    let mut guard = state.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("保险库已锁定")?;

    let mut new_header = VaultHeader::new(m_kib, t_cost, p_cost, kf.is_some());
    new_header.refresh_salt_and_nonce();
    let new_keys = derive_vault_keys(pw.as_bytes(), kf.as_deref().map(|b| b.as_slice()), &new_header)
        .map_err(|e| e.to_string())?;

    v.header = new_header;
    v.keys = new_keys;
    persist_unlocked(v)?;
    Ok(compute_overview(v))
}

#[tauri::command]
pub fn export_encrypted_backup(
    state: State<'_, AppState>,
    destination_path: String,
) -> Result<String, String> {
    let guard = state.vault.lock().unwrap();
    let v = guard.as_ref().ok_or("保险库已锁定")?;
    let bytes = fs::read(&v.path).map_err(|e| format!("读取当前加密保险库失败: {e}"))?;
    let dst = PathBuf::from(destination_path.trim());
    atomic_write_secure(&dst, &bytes).map_err(|e| e.to_string())?;
    Ok(dst.display().to_string())
}
