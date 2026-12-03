# AegisVault

> 旗舰级全离线本地密码管理器 · Rust 密码学内核 + Tauri v2 原生桌面应用  
> High-Security Local-Only Password Manager built with **Rust** (`Argon2id` + Cascaded `XChaCha20-Poly1305` & `AES-256-GCM`) and **Tauri v2**.

**100% 离线运行 · 零云端依赖 · 零遥测 · 双重认证加密 · 内存零化 · 原子安全落盘**

---

## 核心安全设计（Security First）

AegisVault 将全部密钥派生、加解密、剪贴板清理与磁盘写入隔离在原生 **Rust 安全核心** 中，前端仅作为零持久化的受限展示层：

```text
[ 主密码 ] ──┬── (可选: 512-bit 物理 Keyfile → BLAKE3 域分离绑定)
             ▼
       Argon2id (v0x13)
  Standard: 64 MiB / 4 轮 / 4 并发
  High:    128 MiB / 4 轮 / 4 并发 (默认)
  Paranoid: 256 MiB / 6 轮 / 4 并发
             │
             ▼ 64-byte MasterSecret (Zeroizing)
       HKDF-SHA512 域分离扩展
        ├──▶ OuterKey [256-bit] ──▶ 外层 XChaCha20-Poly1305 (192-bit 随机 Nonce)
        └──▶ InnerKey [256-bit] ──▶ 内层 AES-256-GCM (96-bit 随机 Nonce)
                                         ▲
                                         │ 4 KiB 随机块对齐填充（长度隐藏）
                                    [ JSON 保险库明文 ]

  ※ 完整 78 字节 AEGISV01 文件头同时绑定为内外双层 AAD（附加认证数据）
  ※ 每次保存均使用 OsRng 强制刷新内外双层 Nonce，杜绝 Nonce 复用
```

### 八重安全防线

1. **抗 GPU / ASIC 高内存密钥派生（Argon2id）**  
   支持 3 档内存硬件防御参数（64 MiB / 128 MiB / 256 MiB），搭配 256-bit `OsRng` 随机盐，大幅抬高离线暴力破解成本。
2. **可选 512-bit 物理密钥文件（Keyfile 2FA）**  
   内置 `OsRng` 生成装甲格式 512-bit `.key` 文件（`0o600` 权限），与主密码通过域分离 BLAKE3 绑定。即使保险库文件与主密码同时泄露，缺少物理密钥文件仍无法解密。
3. **HKDF-SHA512 子密钥隔离 + 级联双 AEAD 纵深防御**  
   内层 `AES-256-GCM` 与外层 `XChaCha20-Poly1305` 使用完全独立的 256-bit 子密钥与独立随机 Nonce。完整 78 字节文件头绑定为双层 AAD，文件头或密文任意 1 bit 被篡改都会立即触发认证失败并拒解。
4. **4 KiB 长度隐藏随机填充**  
   加密前自动以 `OsRng` 随机字节对齐至 4 KiB 整数倍，隐藏保险库内条目数量与真实明文体积。
5. **全链路内存零化（`Zeroize` / `ZeroizeOnDrop`）**  
   主密码缓冲、派生密钥、解密载荷及条目明文均受 `Zeroize` / `Zeroizing` 保护；手动锁定（`⌘L`）、闲置自动锁定或关闭窗口时立即覆写敏感内存。
6. **最小暴露前端 + 严格离线 CSP**  
   - `list_entries` 仅向 UI 返回条目元数据（标题、账号、分类、强度评分），**绝不批量下发密码与安全笔记**；仅在查看单个条目时按需解密读取。
   - 零 `localStorage` / `sessionStorage` / `IndexedDB` 持久化。
   - Tauri CSP 显式锁定 `connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'`，彻底切断一切外网连接。
7. **防断电原子落盘 & Unix 严格权限**  
   写入同目录唯一 `.tmp` 文件（`0o600`）→ `fsync` 刷盘 → 原子 `rename` 覆盖目标 `.aegis` 文件，确保目录权限 `0o700`、保险库文件权限 `0o600`，断电不损坏且防止同机其他用户读取。
8. **BLAKE3 哈希校验智能剪贴板守护**  
   复制密码后仅在内存中记录其 BLAKE3 摘要；倒计时到期（默认 20 秒，可配置）时仅当当前剪贴板内容仍匹配该摘要才清空，既防残留又绝不误删用户新复制的内容。

完整密码学规范与威胁模型请参见 [SECURITY.md](./SECURITY.md)。

---

## 核心功能

- **多分类凭据管理**：网站登录、银行金融、开发密钥 / API、社交账号、安全笔记、其他凭据，支持收藏置顶、标签与实时检索
- **本地密码健康度体检**：离线评估每条密码的真实信息熵（bits）、预估破解时长、弱密码告警与跨条目重复密码检测（仅比对 BLAKE3 哈希）
- **密码修改历史**：加密保留最近 5 次历史密码，防止改密失误
- **CSPRNG 密码生成器**：支持高熵随机密码（自定义字符池、排除易混淆字符）与 256 词库 Diceware 密码短语双模式
- **在线重加密 & 加密备份**：支持无损更换主密码、升级 Argon2id 档位、绑定/解绑物理 Keyfile，以及一键导出 `.aegis` 加密备份

---

## 项目结构

```text
aegis-vault/
├── src-tauri/                 # Rust 密码学内核与 Tauri v2 原生宿主
│   ├── src/crypto/
│   │   ├── cipher.rs          # Argon2id + HKDF-SHA512 + 级联双 AEAD 加解密
│   │   ├── format.rs          # AEGISV01 78B 文件头解析 & 4 KiB 长度隐藏填充
│   │   ├── storage.rs         # 原子落盘 (0o600/0o700) & 512-bit Keyfile 生成
│   │   └── generator.rs       # OsRng 随机密码 & 256 词 Diceware 生成与熵评估
│   ├── src/clipboard.rs       # BLAKE3 校验倒计时自动清空剪贴板守护
│   ├── src/commands.rs        # 最小暴露 Tauri IPC 命令层
│   ├── src/models.rs          # ZeroizeOnDrop 内存安全数据结构
│   └── tauri.conf.json        # 严格离线 CSP 与打包配置
└── src/                       # React + TypeScript + Tailwind CSS 黑曜石桌面 UI
    ├── components/            # 解锁页 / 侧边栏 / 条目列表 / 详情 / 生成器 / 安全中心
    └── lib/tauri.ts           # 类型安全 IPC 封装
```

---

## 本地构建与测试

### 环境要求

- **Rust** `>= 1.80`（含 `cargo`）
- **Node.js** `>= 20` & **pnpm**
- **macOS**（Xcode Command Line Tools；跨平台亦可按 Tauri v2 要求在 Windows / Linux 上构建）

### 运行密码学与防篡改测试套件

```bash
cd src-tauri
cargo test --release -- --nocapture
```

测试套件完整覆盖：
- 主密码 / 主密码 + Keyfile 往返加解密与错误密钥拒绝
- 文件头 AAD 篡改检测 & 密文单比特篡改检测
- 4 KiB 长度隐藏填充与每次保存 Nonce 唯一性
- 原子落盘 `0o600` / `0o700` 权限、无 `.tmp` 残留与 512-bit Keyfile 生成
- **落盘零明文泄露断言**：验证加密后的 `.aegis` 磁盘原始字节中零明文子串残留

### 开发运行 & 编译原生应用

```bash
# 安装前端依赖
pnpm install

# 开发模式启动桌面端
pnpm tauri dev

# 构建 Release 原生安装包
pnpm tauri build
```

> 默认保险库存储路径（macOS）：`~/Library/Application Support/AegisVault/default.aegis`

---

## 免责声明与开源协议

- **零知识提醒**：AegisVault 不上传、不托管任何密钥或恢复码。**主密码与绑定的物理 Keyfile 一旦遗失均无法找回**，请务必做好离线加密备份。
- 本项目基于 [MIT License](./LICENSE) 开源。
