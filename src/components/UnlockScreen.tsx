import React, { useEffect, useState } from "react";
import {
  Shield,
  KeyRound,
  FileKey2,
  FolderOpen,
  Eye,
  EyeOff,
  Lock,
  Plus,
  Sparkles,
  AlertTriangle,
  CheckCircle2,
} from "lucide-react";
import { api } from "../lib/tauri";
import type { KdfTier, PasswordStrength, VaultOverview, VaultProbeInfo } from "../types/vault";

interface Props {
  onUnlocked: (overview: VaultOverview) => void;
}

const KDF_OPTIONS: { id: KdfTier; title: string; desc: string; tag?: string }[] = [
  { id: "standard", title: "标准安全", desc: "Argon2id · 64 MiB · 4 轮" },
  { id: "high", title: "旗舰安全", desc: "Argon2id · 128 MiB · 4 轮", tag: "推荐" },
  { id: "paranoid", title: "极致防御", desc: "Argon2id · 256 MiB · 6 轮" },
];

export const UnlockScreen: React.FC<Props> = ({ onUnlocked }) => {
  const [mode, setMode] = useState<"unlock" | "create">("unlock");
  const [probe, setProbe] = useState<VaultProbeInfo | null>(null);
  const [vaultPath, setVaultPath] = useState<string>("");
  const [vaultName, setVaultName] = useState<string>("我的核心密码保险库");
  const [password, setPassword] = useState<string>("");
  const [confirmPw, setConfirmPw] = useState<string>("");
  const [showPw, setShowPw] = useState(false);
  const [kdfTier, setKdfTier] = useState<KdfTier>("high");
  const [keyfilePath, setKeyfilePath] = useState<string>("");
  const [strength, setStrength] = useState<PasswordStrength | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>("");
  const [infoMsg, setInfoMsg] = useState<string>("");

  const refreshProbe = async (customPath?: string) => {
    try {
      const info = await api.probeVault(customPath || null);
      setProbe(info);
      setVaultPath(info.path);
      if (!info.exists && !customPath) {
        setMode("create");
      }
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    refreshProbe();
  }, []);

  useEffect(() => {
    if (mode !== "create" || !password) {
      setStrength(null);
      return;
    }
    const t = setTimeout(() => {
      api.checkPasswordStrength(password).then(setStrength).catch(() => {});
    }, 120);
    return () => clearTimeout(t);
  }, [password, mode]);

  const handleChooseVault = async () => {
    setError("");
    const picked = await api.pickVaultFile();
    if (picked) {
      setMode("unlock");
      await refreshProbe(picked);
    }
  };

  const handleChooseKeyfile = async () => {
    setError("");
    const picked = await api.pickKeyfile();
    if (picked) setKeyfilePath(picked);
  };

  const handleGenerateKeyfile = async () => {
    setError("");
    const savePath = await api.pickSaveKeyfile();
    if (!savePath) return;
    try {
      const created = await api.createKeyfile(savePath);
      setKeyfilePath(created);
      setInfoMsg("已生成 512-bit 物理 Keyfile（权限 0600），请务必离线备份，丢失将无法解密保险库。");
    } catch (e) {
      setError(String(e));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setInfoMsg("");
    if (!password) {
      setError("请输入主密码");
      return;
    }
    if (mode === "create") {
      if (password.length < 10) {
        setError("旗舰级安全要求主密码至少 10 位");
        return;
      }
      if (password !== confirmPw) {
        setError("两次输入的主密码不一致");
        return;
      }
    }

    setBusy(true);
    try {
      const overview =
        mode === "create"
          ? await api.createVault({
              vaultName,
              masterPassword: password,
              kdfTier,
              vaultPath: vaultPath || null,
              keyfilePath: keyfilePath || null,
            })
          : await api.unlockVault({
              masterPassword: password,
              vaultPath: vaultPath || null,
              keyfilePath: keyfilePath || null,
            });
      setPassword("");
      setConfirmPw("");
      onUnlocked(overview);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const strengthColor =
    !strength
      ? "#4B5568"
      : strength.score < 45
        ? "#F26D7D"
        : strength.score < 72
          ? "#E7C578"
          : "#5FD4A2";

  return (
    <div className="relative flex h-screen w-screen items-center justify-center overflow-hidden bg-[#090B10] px-6">
      {/* Subtle architectural radial glow */}
      <div
        className="pointer-events-none absolute -top-48 left-1/2 h-[540px] w-[780px] -translate-x-1/2 rounded-full opacity-25 blur-[130px]"
        style={{ background: "radial-gradient(circle, #D8B467 0%, rgba(16,24,42,0) 70%)" }}
      />

      <div className="vault-glass relative z-10 w-full max-w-[520px] rounded-2xl p-8">
        {/* Header */}
        <div className="mb-6 flex items-center justify-between">
          <div className="flex items-center gap-3.5">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-[#D8B467]/35 bg-[#161C2B] shadow-inner">
              <Shield className="h-6 w-6 text-[#E7C578]" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-wide text-[#F7F3E8]">AegisVault</h1>
              <p className="text-xs text-[#8D96AA]">本地零联网 · 级联双认证加密保险库</p>
            </div>
          </div>

          <div className="flex rounded-lg border border-white/10 bg-[#0B0E16] p-1 text-xs">
            <button
              type="button"
              onClick={() => {
                setMode("unlock");
                setError("");
              }}
              className={`rounded-md px-3 py-1.5 transition ${
                mode === "unlock"
                  ? "bg-[#1D2436] font-medium text-[#F2D58B]"
                  : "text-[#8A93A8] hover:text-white"
              }`}
            >
              解锁
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("create");
                setError("");
              }}
              className={`rounded-md px-3 py-1.5 transition ${
                mode === "create"
                  ? "bg-[#1D2436] font-medium text-[#F2D58B]"
                  : "text-[#8A93A8] hover:text-white"
              }`}
            >
              新建库
            </button>
          </div>
        </div>

        {/* Vault File Bar */}
        <div className="mb-5 flex items-center justify-between gap-2 rounded-xl border border-white/8 bg-[#0C101A]/90 px-3.5 py-2.5 text-xs">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 text-[#8D96AA]">
              <span>保险库文件</span>
              {probe?.exists && mode === "unlock" && (
                <span className="rounded bg-[#5FD4A2]/15 px-1.5 py-0.5 text-[10px] text-[#5FD4A2]">
                  {probe.kdf_summary}
                </span>
              )}
              {probe?.exists && probe.uses_keyfile && mode === "unlock" && (
                <span className="rounded bg-[#E7C578]/15 px-1.5 py-0.5 text-[10px] text-[#E7C578]">
                  需 Keyfile
                </span>
              )}
            </div>
            <div className="mt-0.5 truncate mono-secret text-[11px] text-[#CFD5E3]">
              {vaultPath || "默认安全目录"}
            </div>
          </div>
          {mode === "unlock" && (
            <button
              type="button"
              onClick={handleChooseVault}
              className="flex shrink-0 items-center gap-1 rounded-lg border border-white/10 bg-[#171E2E] px-2.5 py-1.5 text-[#D8DFEE] transition hover:border-[#D8B467]/40 hover:text-[#F2D58B]"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              切换
            </button>
          )}
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {mode === "create" && (
            <div>
              <label className="mb-1.5 block text-xs text-[#9BA4B8]">保险库名称</label>
              <input
                type="text"
                value={vaultName}
                onChange={(e) => setVaultName(e.target.value)}
                placeholder="例如：个人核心密码库"
                className="w-full rounded-xl border border-white/10 bg-[#0C101A] px-3.5 py-2.5 text-sm text-white outline-none transition focus:border-[#D8B467]/60"
              />
            </div>
          )}

          {/* Master Password */}
          <div>
            <label className="mb-1.5 flex items-center justify-between text-xs text-[#9BA4B8]">
              <span>主密码（唯一解密钥匙，不可找回）</span>
              {mode === "create" && strength && (
                <span style={{ color: strengthColor }} className="font-medium">
                  {strength.label} · {strength.entropy_bits} bits
                </span>
              )}
            </label>
            <div className="relative">
              <KeyRound className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#7B8499]" />
              <input
                type={showPw ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoFocus
                placeholder={mode === "create" ? "建议 14 位以上高熵短语或强密码" : "输入主密码解锁保险库"}
                className="mono-secret w-full rounded-xl border border-white/10 bg-[#0C101A] py-2.5 pr-10 pl-10 text-sm text-white outline-none transition focus:border-[#D8B467]/60"
              />
              <button
                type="button"
                onClick={() => setShowPw((v) => !v)}
                className="absolute top-1/2 right-3 -translate-y-1/2 text-[#7B8499] hover:text-[#E7C578]"
              >
                {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {mode === "create" && strength && (
              <div className="mt-2">
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/8">
                  <div
                    className="h-full rounded-full transition-all duration-300"
                    style={{ width: `${strength.score}%`, backgroundColor: strengthColor }}
                  />
                </div>
                <div className="mt-1 text-[11px] text-[#838DA3]">
                  离线抗破解估算（Argon2id 保护）：{strength.crack_time_estimate}
                </div>
              </div>
            )}
          </div>

          {mode === "create" && (
            <>
              <div>
                <label className="mb-1.5 block text-xs text-[#9BA4B8]">确认主密码</label>
                <input
                  type={showPw ? "text" : "password"}
                  value={confirmPw}
                  onChange={(e) => setConfirmPw(e.target.value)}
                  placeholder="再次输入主密码"
                  className="mono-secret w-full rounded-xl border border-white/10 bg-[#0C101A] px-3.5 py-2.5 text-sm text-white outline-none transition focus:border-[#D8B467]/60"
                />
              </div>

              {/* Argon2id Tier Selector */}
              <div>
                <label className="mb-1.5 block text-xs text-[#9BA4B8]">
                  Argon2id 抗暴力破解强度（内存硬占用）
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {KDF_OPTIONS.map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setKdfTier(opt.id)}
                      className={`rounded-xl border p-2.5 text-left transition ${
                        kdfTier === opt.id
                          ? "border-[#D8B467]/70 bg-[#D8B467]/12"
                          : "border-white/8 bg-[#0C101A] hover:border-white/20"
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs font-medium text-[#F5EFE0]">
                        <span>{opt.title}</span>
                        {opt.tag && (
                          <span className="rounded bg-[#E7C578]/20 px-1 py-0.5 text-[9px] text-[#E7C578]">
                            {opt.tag}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 text-[10px] text-[#8A94AA]">{opt.desc}</div>
                    </button>
                  ))}
                </div>
              </div>
            </>
          )}

          {/* Optional Physical Keyfile 2FA */}
          <div className="rounded-xl border border-white/8 bg-[#0C101A]/75 p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-[#C7CFDF]">
                <FileKey2 className="h-4 w-4 text-[#E7C578]" />
                <span>物理 Keyfile 双因子（可选）</span>
              </div>
              <div className="flex items-center gap-1.5 text-[11px]">
                {mode === "create" && (
                  <button
                    type="button"
                    onClick={handleGenerateKeyfile}
                    className="flex items-center gap-1 rounded-lg border border-[#D8B467]/30 bg-[#D8B467]/10 px-2 py-1 text-[#F2D58B] hover:bg-[#D8B467]/20"
                  >
                    <Sparkles className="h-3 w-3" />
                    生成新密钥
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleChooseKeyfile}
                  className="rounded-lg border border-white/10 bg-[#171E2E] px-2 py-1 text-[#CFD6E6] hover:text-white"
                >
                  选择文件
                </button>
                {keyfilePath && (
                  <button
                    type="button"
                    onClick={() => setKeyfilePath("")}
                    className="rounded-lg px-1.5 py-1 text-[#8D96AA] hover:text-[#F26D7D]"
                  >
                    清除
                  </button>
                )}
              </div>
            </div>
            {keyfilePath && (
              <div className="mt-2 truncate rounded bg-[#141A29] px-2.5 py-1 mono-secret text-[11px] text-[#5FD4A2]">
                {keyfilePath}
              </div>
            )}
          </div>

          {infoMsg && (
            <div className="flex items-start gap-2 rounded-xl border border-[#5FD4A2]/30 bg-[#5FD4A2]/10 px-3 py-2 text-xs text-[#9CE7C6]">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#5FD4A2]" />
              <span>{infoMsg}</span>
            </div>
          )}

          {error && (
            <div className="flex items-start gap-2 rounded-xl border border-[#F26D7D]/35 bg-[#F26D7D]/10 px-3 py-2 text-xs text-[#FCA5AF]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#F26D7D]" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="gold-btn flex w-full items-center justify-center gap-2 rounded-xl py-3 text-sm transition"
          >
            {mode === "create" ? <Plus className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
            <span>
              {busy
                ? "正在执行 Argon2id 高内存密钥派生..."
                : mode === "create"
                  ? "创建并加密初始化保险库"
                  : "验证并解锁保险库"}
            </span>
          </button>
        </form>

        {/* Crypto Footer Spec */}
        <div className="mt-6 flex flex-wrap items-center justify-center gap-x-3 gap-y-1 border-t border-white/8 pt-4 text-[10px] tracking-wider text-[#6F788E]">
          <span>ARGON2ID</span>
          <span>·</span>
          <span>HKDF-SHA512</span>
          <span>·</span>
          <span>XCHACHA20-POLY1305 × AES-256-GCM</span>
          <span>·</span>
          <span>4 KiB 隐藏长度填充</span>
          <span>·</span>
          <span>ZEROIZE 内存擦除</span>
        </div>
      </div>
    </div>
  );
};
