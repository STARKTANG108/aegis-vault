use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("文件读写失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("无法定位本地应用安全数据目录")]
    NoDataDir,
}

pub fn default_vault_dir() -> Result<PathBuf, StorageError> {
    let base = dirs::data_local_dir().ok_or(StorageError::NoDataDir)?;
    let dir = base.join("AegisVault");
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

pub fn default_vault_path() -> Result<PathBuf, StorageError> {
    Ok(default_vault_dir()?.join("default.aegis"))
}

/// Crash-safe atomic write with strict owner-only permissions (0o600 on Unix):
/// 1) Write to sibling temp file created with 0o600
/// 2) fsync temp file to physical storage
/// 3) Atomic rename over destination path
pub fn atomic_write_secure(path: &Path, data: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }

    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault"),
        Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let write_res: Result<(), std::io::Error> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(e));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(e));
    }

    #[cfg(unix)]
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));

    Ok(())
}

/// Generates a 512-bit CSPRNG armored physical Keyfile (0o600 permissions) for 2FA local unlock.
pub fn generate_keyfile(path: &Path) -> Result<String, StorageError> {
    let mut raw = [0u8; 64];
    OsRng.fill_bytes(&mut raw);
    let mut hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let checksum = blake3::hash(&raw).to_hex();
    let mut content = format!(
        "-----BEGIN AEGISVAULT KEYFILE V1-----\n{}\n{}\n# BLAKE3: {}\n-----END AEGISVAULT KEYFILE V1-----\n",
        &hex[0..64],
        &hex[64..128],
        &checksum[0..16]
    );
    let res = atomic_write_secure(path, content.as_bytes());
    raw.zeroize();
    hex.zeroize();
    content.zeroize();
    res?;
    Ok(path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::cipher::{decrypt_vault, derive_vault_keys, encrypt_with_keys};
    use crate::crypto::format::{VaultHeader, MAGIC};

    fn unique_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aegis_vault_test_{tag}_{}", Uuid::new_v4()));
        dir
    }

    #[test]
    fn atomic_write_secure_enforces_0600_and_leaves_no_tmp() {
        let dir = unique_test_dir("atomic");
        let file = dir.join("vault.aegis");

        atomic_write_secure(&file, b"first-version").expect("first write");
        atomic_write_secure(&file, b"second-version").expect("atomic overwrite");

        let data = fs::read(&file).expect("read back");
        assert_eq!(data, b"second-version");

        #[cfg(unix)]
        {
            let file_mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "vault file must be owner read/write only");
            assert_eq!(dir_mode, 0o700, "vault dir must be owner rwx only");
        }

        let tmp_count = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(tmp_count, 0, "no temp files should remain after atomic rename");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_keyfile_produces_armored_512bit_0600_file() {
        let dir = unique_test_dir("keyfile");
        let kf1 = dir.join("key1.aegiskey");
        let kf2 = dir.join("key2.aegiskey");

        generate_keyfile(&kf1).expect("generate kf1");
        generate_keyfile(&kf2).expect("generate kf2");

        let c1 = fs::read_to_string(&kf1).unwrap();
        let c2 = fs::read_to_string(&kf2).unwrap();
        assert!(c1.starts_with("-----BEGIN AEGISVAULT KEYFILE V1-----\n"));
        assert!(c1.contains("-----END AEGISVAULT KEYFILE V1-----"));
        assert_ne!(c1, c2, "CSPRNG keyfiles must be unique");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&kf1).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_vault_contains_zero_plaintext_and_starts_with_magic() {
        let dir = unique_test_dir("zero_leak");
        let vault_path = dir.join("default.aegis");
        let keyfile_path = dir.join("master.aegiskey");
        generate_keyfile(&keyfile_path).unwrap();
        let kf_bytes = fs::read(&keyfile_path).unwrap();

        let payload = br#"{"title":"GitHub Enterprise","username":"stark@example.com","password":"MySuperSecretPass_9988!","notes":"recovery-seed-alpha-omega"}"#;
        let mut header = VaultHeader::new(8192, 2, 1, true);
        let keys = derive_vault_keys(b"MasterPass#2026!", Some(&kf_bytes), &header)
            .expect("derive keys");
        let encrypted =
            encrypt_with_keys(&keys, &mut header, payload).expect("encrypt vault");
        atomic_write_secure(&vault_path, &encrypted).expect("write vault");

        let raw_on_disk = fs::read(&vault_path).expect("read disk bytes");
        assert_eq!(&raw_on_disk[0..8], MAGIC);

        for needle in [
            b"GitHub Enterprise".as_slice(),
            b"stark@example.com".as_slice(),
            b"MySuperSecretPass_9988!".as_slice(),
            b"recovery-seed-alpha-omega".as_slice(),
            b"MasterPass#2026!".as_slice(),
        ] {
            let found = raw_on_disk.windows(needle.len()).any(|w| w == needle);
            assert!(
                !found,
                "plaintext leaked to disk: {}",
                String::from_utf8_lossy(needle)
            );
        }

        let (_hdr, _keys, decrypted) =
            decrypt_vault(&raw_on_disk, b"MasterPass#2026!", Some(&kf_bytes))
                .expect("decrypt from disk");
        assert_eq!(decrypted.as_slice(), payload);

        let _ = fs::remove_dir_all(&dir);
    }
}
