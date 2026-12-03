# Security Policy & Cryptographic Specification

**AegisVault** is designed from the ground up as a **100% offline, zero-cloud, zero-telemetry** local password manager whose cryptographic engine lives entirely in Rust.

---

## 1. Cryptographic Pipeline (`AEGISV01`)

### 1.1 Key Derivation & Optional Physical 2FA (Keyfile)

1. **Optional 512-bit Keyfile Binding** (`src-tauri/src/crypto/cipher.rs`):
   - When a physical Keyfile is attached (minimum 16 bytes; built-in generator emits a 512-bit CSPRNG armored file via `OsRng` with `0o600` permissions):
     - `kf_digest = BLAKE3(keyfile_bytes)`
     - `IKM = BLAKE3-DeriveKey("AegisVault-v1-Password-Keyfile-Bind", len_le64(password) || password || kf_digest)`
   - Without a Keyfile: `IKM = password`.
2. **Memory-Hard KDF — Argon2id (v0x13)**:
   - `MasterSecret[64] = Argon2id(IKM, salt[32], m_kib, t_cost, p_cost)`
   - Built-in security tiers:
     - `Standard`: `64 MiB` memory, `4` iterations, `4` lanes
     - `High` *(default)*: `128 MiB` memory, `4` iterations, `4` lanes
     - `Paranoid`: `256 MiB` memory, `6` iterations, `4` lanes
   - `salt[32]` is generated via `OsRng` on vault creation and refreshed on every master password / KDF / Keyfile re-key.
3. **Domain-Separated Subkey Expansion — HKDF-SHA512**:
   - `OuterKey[32] = HKDF-SHA512-Expand(MasterSecret, salt, "aegis-v1-outer-xchacha20poly1305")`
   - `InnerKey[32] = HKDF-SHA512-Expand(MasterSecret, salt, "aegis-v1-inner-aes256gcm")`
   - Neither AEAD layer shares key material with the other.

### 1.2 Length-Hiding Padding & Cascaded Dual AEAD

1. **4 KiB Random Block Padding** (`src-tauri/src/crypto/format.rs`):
   - Plaintext JSON is prefixed with its 4-byte little-endian length and padded with `OsRng` random bytes to the next multiple of `4096` bytes, obscuring entry count and payload size on disk.
2. **Inner Encryption — AES-256-GCM**:
   - Fresh 96-bit `inner_nonce` (`OsRng`) on every save.
   - `AAD = full 78-byte AEGISV01 header`.
   - Produces `inner_payload = inner_nonce[12] || AES-256-GCM(InnerKey, inner_nonce, padded_plaintext, AAD=header)`.
3. **Outer Encryption — XChaCha20-Poly1305**:
   - Fresh 192-bit `outer_nonce` (`OsRng`, stored in header) on every save.
   - `AAD = full 78-byte AEGISV01 header`.
   - Produces `outer_ct = XChaCha20-Poly1305(OuterKey, outer_nonce, inner_payload, AAD=header)`.
4. **Tamper Authenticity**:
   - Modifying **any single bit** in the 78-byte header (magic, version, flags, Argon2id parameters, salt, outer nonce) or in the ciphertext causes immediate Poly1305 / GCM authentication rejection before any plaintext is parsed.

### 1.3 Binary File Layout (`AEGISV01`)

| Offset | Length | Field | Description |
|---:|---:|---|---|
| `0` | 8 B | `MAGIC` | Fixed ASCII `AEGISV01` |
| `8` | 1 B | `version` | Format version (`1`) |
| `9` | 1 B | `flags` | Bit `0x01`: Keyfile required; Bit `0x02`: Cascaded Dual AEAD |
| `10` | 4 B | `argon_m_kib` | Argon2id memory in KiB (little-endian `u32`) |
| `14` | 4 B | `argon_t_cost` | Argon2id iterations (little-endian `u32`) |
| `18` | 4 B | `argon_p_cost` | Argon2id parallelism / lanes (little-endian `u32`) |
| `22` | 32 B | `salt` | CSPRNG 256-bit salt |
| `54` | 24 B | `outer_nonce` | CSPRNG 192-bit XChaCha20-Poly1305 nonce (rotated every save) |
| `78` | N B | `ciphertext` | Outer AEAD ciphertext + 16-byte Poly1305 tag |

---

## 2. Runtime & System Hardening

- **Memory Scrubbing**: `VaultKeys`, `VaultPayload`, `VaultEntry`, `PasswordHistoryItem`, and transient password / keyfile / JSON buffers use `zeroize` / `ZeroizeOnDrop` / `Zeroizing<T>` so sensitive RAM is overwritten on lock, window close, or drop.
- **Least-Exposure UI Architecture**:
  - `list_entries` sends metadata only (`title`, `username`, `url`, category, strength score, reuse flag) — **never** passwords or secure notes.
  - Secrets are fetched on-demand per selected entry via `get_entry_secret`.
  - Zero `localStorage`, `sessionStorage`, or `IndexedDB` persistence.
- **Strict Offline CSP**:
  - `connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'` — blocks all outbound network requests at the WebView layer.
- **Crash-Safe Atomic Disk Writes**:
  - Writes to a unique sibling `.tmp` file created with `0o600` mode, calls `fsync`, atomically renames over the `.aegis` vault file, and enforces `0o600` file / `0o700` directory permissions on Unix.
- **Hash-Checked Smart Clipboard Guard**:
  - Copies via OS native clipboard (`arboard`), stores only the **BLAKE3 hash** of the copied secret, and after the countdown expires (default 20 s) clears the clipboard **only if** the current clipboard hash still matches.
- **Idle Auto-Lock & Panic Lock**:
  - Configurable idle timeout watchdog + instant `⌘L` lock + automatic memory wipe when the application window closes.

---

## 3. Threat Model & Boundaries

**Defends strongly against:**
- Stolen `.aegis` vault files (offline brute-force via GPU/ASIC clusters, ciphertext/header tampering, metadata/length analysis).
- Multi-user local file snooping (`0o600` / `0o700` permissions).
- Cloud breaches, supply-chain telemetry exfiltration, or network MITM (zero network capabilities).
- Leftover secrets in system clipboard or unclosed app memory.

**Out of scope (inherent to any local software):**
- Compromised OS kernel / rootkit / hardware keylogger actively observing keystrokes or screen capture while the vault is unlocked.
- Forgotten Master Password or lost physical Keyfile (by zero-knowledge design, recovery is mathematically impossible).

---

## 4. Verifying Cryptographic Tests Locally

```bash
cd src-tauri
cargo test --release -- --nocapture
```

---

## 5. Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details. Instead, use GitHub's private Security Advisory feature on this repository so the issue can be investigated and patched responsibly.
