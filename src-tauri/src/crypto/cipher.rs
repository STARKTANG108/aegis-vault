use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha512;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::format::{
    pad_plaintext, unpad_plaintext, FormatError, VaultHeader, HEADER_LEN, INNER_NONCE_LEN,
};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("{0}")]
    Format(#[from] FormatError),
    #[error("该保险库已绑定物理 Keyfile，请先选择对应的密钥文件后再解锁")]
    KeyfileRequired,
    #[error("该保险库未启用 Keyfile，请取消选择密钥文件后再试")]
    UnexpectedKeyfile,
    #[error("密钥文件为空或长度不足（至少需 16 字节）")]
    InvalidKeyfile,
    #[error("密钥派生失败: {0}")]
    KdfFailed(String),
    #[error("加密过程出错")]
    EncryptFailed,
    #[error("解锁失败：主密码错误、Keyfile 不匹配，或保险库文件已被篡改")]
    AuthenticationFailed,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKeys {
    pub outer_xchacha_key: [u8; 32],
    pub inner_aes_key: [u8; 32],
}

/// Derives separated 256-bit outer (XChaCha20-Poly1305) and inner (AES-256-GCM) keys via:
///   IKM = BLAKE3-DeriveKey(password || BLAKE3(keyfile))  [if keyfile present]
///   MasterSecret[64] = Argon2id(IKM, salt, m_kib, t_cost, p_cost)
///   OuterKey[32], InnerKey[32] = HKDF-SHA512(MasterSecret, salt, domain_info)
pub fn derive_vault_keys(
    password: &[u8],
    keyfile_bytes: Option<&[u8]>,
    header: &VaultHeader,
) -> Result<VaultKeys, CryptoError> {
    let ikm: Zeroizing<Vec<u8>> = match keyfile_bytes {
        Some(kf) => {
            if kf.len() < 16 {
                return Err(CryptoError::InvalidKeyfile);
            }
            let kf_digest = Zeroizing::new(*blake3::hash(kf).as_bytes());
            let mut hasher = blake3::Hasher::new_derive_key("AegisVault-v1-Password-Keyfile-Bind");
            hasher.update(&(password.len() as u64).to_le_bytes());
            hasher.update(password);
            hasher.update(&*kf_digest);
            let combined = Zeroizing::new(*hasher.finalize().as_bytes());
            Zeroizing::new(combined.to_vec())
        }
        None => Zeroizing::new(password.to_vec()),
    };

    let params = Params::new(
        header.argon_m_kib,
        header.argon_t_cost,
        header.argon_p_cost,
        Some(64),
    )
    .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut master_secret = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(&ikm, &header.salt, &mut *master_secret)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let hk = Hkdf::<Sha512>::new(Some(&header.salt), &*master_secret);
    let mut outer_xchacha_key = [0u8; 32];
    let mut inner_aes_key = [0u8; 32];
    hk.expand(b"aegis-v1-outer-xchacha20poly1305", &mut outer_xchacha_key)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    hk.expand(b"aegis-v1-inner-aes256gcm", &mut inner_aes_key)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    Ok(VaultKeys {
        outer_xchacha_key,
        inner_aes_key,
    })
}

/// Encrypts plaintext using cascaded dual AEAD:
///   Outer: XChaCha20-Poly1305 (fresh 192-bit nonce, AAD = full 78-byte header)
///   Inner: AES-256-GCM (fresh 96-bit nonce, AAD = full 78-byte header, 4 KiB padded payload)
pub fn encrypt_with_keys(
    keys: &VaultKeys,
    header: &mut VaultHeader,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    header.refresh_outer_nonce();
    let header_bytes = header.to_bytes();

    // 1. Pad plaintext to 4 KiB block boundary
    let padded = pad_plaintext(plaintext);

    // 2. Inner layer: AES-256-GCM with fresh random 96-bit nonce + header AAD
    let mut inner_nonce_bytes = [0u8; INNER_NONCE_LEN];
    OsRng.fill_bytes(&mut inner_nonce_bytes);
    let aes_cipher = Aes256Gcm::new(&keys.inner_aes_key.into());
    let inner_ct = aes_cipher
        .encrypt(
            AesNonce::from_slice(&inner_nonce_bytes),
            Payload {
                msg: padded.as_slice(),
                aad: &header_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut inner_envelope = Zeroizing::new(Vec::with_capacity(INNER_NONCE_LEN + inner_ct.len()));
    inner_envelope.extend_from_slice(&inner_nonce_bytes);
    inner_envelope.extend_from_slice(&inner_ct);

    // 3. Outer layer: XChaCha20-Poly1305 with fresh random 192-bit nonce + header AAD
    let chacha_cipher = XChaCha20Poly1305::new(&keys.outer_xchacha_key.into());
    let outer_ct = chacha_cipher
        .encrypt(
            XNonce::from_slice(&header.outer_nonce),
            Payload {
                msg: inner_envelope.as_slice(),
                aad: &header_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + outer_ct.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&outer_ct);
    Ok(out)
}

/// Authenticates and decrypts an AEGIS v1 blob, returning header, derived keys, and zeroizing plaintext.
pub fn decrypt_vault(
    blob: &[u8],
    password: &[u8],
    keyfile_bytes: Option<&[u8]>,
) -> Result<(VaultHeader, VaultKeys, Zeroizing<Vec<u8>>), CryptoError> {
    let header = VaultHeader::from_bytes(blob)?;
    if header.uses_keyfile() && keyfile_bytes.is_none() {
        return Err(CryptoError::KeyfileRequired);
    }
    if !header.uses_keyfile() && keyfile_bytes.is_some() {
        return Err(CryptoError::UnexpectedKeyfile);
    }

    let keys = derive_vault_keys(password, keyfile_bytes, &header)?;
    let header_bytes = &blob[0..HEADER_LEN];
    let outer_ct = &blob[HEADER_LEN..];

    // 1. Outer layer verify & decrypt (XChaCha20-Poly1305)
    let chacha_cipher = XChaCha20Poly1305::new(&keys.outer_xchacha_key.into());
    let inner_envelope = Zeroizing::new(
        chacha_cipher
            .decrypt(
                XNonce::from_slice(&header.outer_nonce),
                Payload {
                    msg: outer_ct,
                    aad: header_bytes,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );

    if inner_envelope.len() <= INNER_NONCE_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let (inner_nonce_bytes, inner_ct) = inner_envelope.split_at(INNER_NONCE_LEN);

    // 2. Inner layer verify & decrypt (AES-256-GCM)
    let aes_cipher = Aes256Gcm::new(&keys.inner_aes_key.into());
    let padded = Zeroizing::new(
        aes_cipher
            .decrypt(
                AesNonce::from_slice(inner_nonce_bytes),
                Payload {
                    msg: inner_ct,
                    aad: header_bytes,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );

    let plaintext = unpad_plaintext(&padded)?;
    Ok((header, keys, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_header(uses_keyfile: bool) -> VaultHeader {
        // Fast valid Argon2id parameters for unit test speed (8 MiB, 1 iter)
        VaultHeader::new(8_192, 1, 1, uses_keyfile)
    }

    #[test]
    fn roundtrip_password_only() {
        let mut hdr = fast_header(false);
        let pw = b"Correct-Horse-Battery-Staple-2026!";
        let keys = derive_vault_keys(pw, None, &hdr).unwrap();
        let secret = br#"{"vault_name":"Test","entries":[{"password":"s3cr3t!"}]}"#;
        let blob = encrypt_with_keys(&keys, &mut hdr, secret).unwrap();

        let (dec_hdr, _dec_keys, pt) = decrypt_vault(&blob, pw, None).unwrap();
        assert_eq!(pt.as_slice(), secret);
        assert_eq!(dec_hdr.salt, hdr.salt);
        assert!(!dec_hdr.uses_keyfile());
    }

    #[test]
    fn roundtrip_with_keyfile_and_wrong_keyfile_rejection() {
        let mut hdr = fast_header(true);
        let pw = b"MasterPass#9988";
        let kf = b"0123456789abcdef_super_random_physical_keyfile_material_256bit";
        let keys = derive_vault_keys(pw, Some(kf), &hdr).unwrap();
        let secret = b"top-secret-seed-phrase";
        let blob = encrypt_with_keys(&keys, &mut hdr, secret).unwrap();

        // Valid unlock
        let (_, _, pt) = decrypt_vault(&blob, pw, Some(kf)).unwrap();
        assert_eq!(pt.as_slice(), secret);

        // Missing keyfile rejected
        assert!(matches!(
            decrypt_vault(&blob, pw, None),
            Err(CryptoError::KeyfileRequired)
        ));

        // 1-byte modified keyfile rejected
        let mut bad_kf = kf.to_vec();
        bad_kf[0] ^= 0x01;
        assert!(matches!(
            decrypt_vault(&blob, pw, Some(&bad_kf)),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn wrong_password_rejected() {
        let mut hdr = fast_header(false);
        let keys = derive_vault_keys(b"right-password", None, &hdr).unwrap();
        let blob = encrypt_with_keys(&keys, &mut hdr, b"vault-data").unwrap();
        assert!(matches!(
            decrypt_vault(&blob, b"wrong-password", None),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn header_aad_tamper_detected() {
        let mut hdr = fast_header(false);
        let pw = b"strong-pass";
        let keys = derive_vault_keys(pw, None, &hdr).unwrap();
        let mut blob = encrypt_with_keys(&keys, &mut hdr, b"secret").unwrap();
        // Flip 1 bit in flags byte inside header (AAD-protected!)
        blob[9] ^= 0x04;
        assert!(matches!(
            decrypt_vault(&blob, pw, None),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn ciphertext_tamper_detected() {
        let mut hdr = fast_header(false);
        let pw = b"strong-pass";
        let keys = derive_vault_keys(pw, None, &hdr).unwrap();
        let mut blob = encrypt_with_keys(&keys, &mut hdr, b"secret").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x80;
        assert!(matches!(
            decrypt_vault(&blob, pw, None),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn length_hiding_4kib_padding_and_fresh_nonces() {
        let mut hdr = fast_header(false);
        let pw = b"strong-pass";
        let keys = derive_vault_keys(pw, None, &hdr).unwrap();
        let blob_small = encrypt_with_keys(&keys, &mut hdr, b"hi").unwrap();
        let blob_medium = encrypt_with_keys(&keys, &mut hdr, &vec![b'A'; 3500]).unwrap();
        // Both fall inside first 4096-byte padded block -> identical ciphertext length!
        assert_eq!(blob_small.len(), blob_medium.len());
        // Fresh nonces produce totally different outer blobs
        let blob_again = encrypt_with_keys(&keys, &mut hdr, b"hi").unwrap();
        assert_ne!(blob_small, blob_again);
    }
}
