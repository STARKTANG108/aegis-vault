import React, { useState } from "react";
import { X, Shield, Download, KeyRound, FileKey2, CheckCircle2, AlertTriangle } from "lucide-react";
import { api } from "../lib/tauri";
import type { KdfTier, VaultOverview } from "../types/vault";

interface Props {
  open: boolean;
  overview: VaultOverview;
  onClose: () => void;
  onOverviewUpdated: (ov: VaultOverview) => void;
}

export const SecurityModal: React.FC<Props> = ({
  open,
  overview,
  onClose,
  onOverviewUpdated,
}) => {
  const [autoLock, setAutoLock] = useState(overview.auto_lock_minutes);
  const [clipSecs, setClipSecs] = useState(overview.clipboard_clear_secs);
  const [newPw, setNewPw] = useState("");
  const [confirmNewPw, setConfirmNewPw] = useState("");
  const [newTier, setNewTier] = useState<KdfTier>("high");
  const [newKeyfile, setNewKeyfile] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  if (!open) return null;

  const handleSavePrefs = async () => {
    setErr("");
    setMsg("");
    setBusy(true);
    try {
      const ov = await api.updateSecuritySettings(autoLock, clipSecs);
      onOverviewUpdated(ov);
      setMsg("安全策略已更新并重新加密落盘。");
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExportBackup = async () => {
    setErr("");
    setMsg("");
    const date = new Date().toISOString().slice(0, 10);
    const dst = await api.pickSaveBackup(`aegis-backup-${date}.aegis`);
    if (!dst) return;
    try {
      const saved = await api.exportEncryptedBackup(dst);
      setMsg(`已原子导出加密备份（0600 权限）：${saved}`);
    } catch (e) {
      setErr(String(e));
    }
  };

  const handleRekey = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    if (newPw.length < 10) {
      setErr("新主密码至少需要 10 位");
      return;
    }
    if (newPw !== confirmNewPw) {
      setErr("两次输入的新主密码不一致");
      return;
    }
    setBusy(true);
    try {
      const ov = await api.changeMasterPassword({
        newPassword: newPw,
        newKdfTier: newTier,
        newKeyfilePath: newKeyfile || null,
      });
      setNewPw("");
      setConfirmNewPw("");
      onOverviewUpdated(ov);
      setMsg("已生成全新 256-bit Salt 并使用新主密钥全库重加密完成！");
    } catch (ex) {
      setErr(String(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/72 backdrop-blur-sm">
      <div className="vault-glass max-h-[88vh] w-full max-w-[600px] overflow-y-auto rounded-2xl p-6">
        <div className="mb-5 flex items-center justify-between border-b border-white/8 pb-4">
          <div className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-[#E7C578]" />
            <div>
              <h3 className="text-base font-semibold text-[#F6F1E6]">加密规格、安全策略与离线备份</h3>
              <p className="text-[11px] text-[#838DA3]">全量本地零联网加密，所有更改自动生成全新 Nonce 原子写入</p>
            </div>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-[#838DA3] hover:bg-white/6 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Cryptographic Spec Readout */}
        <div className="mb-5 grid grid-cols-2 gap-2.5 rounded-xl border border-[#D8B467]/20 bg-[#0B0F19] p-4 text-xs">
          <div>
            <div className="text-[10px] text-[#7A849C]">密钥派生 (KDF)</div>
            <div className="mt-0.5 font-medium text-[#F2D58B]">{overview.kdf_summary}</div>
          </div>
          <div>
            <div className="text-[10px] text-[#7A849C]">双重认证加密算法</div>
            <div className="mt-0.5 font-medium text-[#5FD4A2]">XChaCha20-Poly1305 × AES-256-GCM</div>
          </div>
          <div>
            <div className="text-[10px] text-[#7A849C]">物理 Keyfile 双因子</div>
            <div className="mt-0.5 text-[#E5EAF5]">{overview.uses_keyfile ? "已启用绑定" : "未启用（仅主密码）"}</div>
          </div>
          <div>
            <div className="text-[10px] text-[#7A849C]">磁盘文件大小（4 KiB 隐藏填充）</div>
            <div className="mt-0.5 mono-secret text-[#E5EAF5]">{(overview.file_size_bytes / 1024).toFixed(2)} KiB</div>
          </div>
          <div className="col-span-2">
            <div className="text-[10px] text-[#7A849C]">保险库路径</div>
            <div className="mt-0.5 truncate mono-secret text-[11px] text-[#AAB3C8]">{overview.vault_path}</div>
          </div>
        </div>

        {msg && (
          <div className="mb-4 flex items-start gap-2 rounded-xl border border-[#5FD4A2]/35 bg-[#5FD4A2]/10 px-3.5 py-2.5 text-xs text-[#9CE7C6]">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#5FD4A2]" />
            <span>{msg}</span>
          </div>
        )}
        {err && (
          <div className="mb-4 flex items-start gap-2 rounded-xl border border-[#F26D7D]/35 bg-[#F26D7D]/10 px-3.5 py-2.5 text-xs text-[#FCA5AF]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#F26D7D]" />
            <span>{err}</span>
          </div>
        )}

        {/* Runtime Guard Settings */}
        <div className="mb-5 rounded-xl border border-white/8 bg-[#0E1320] p-4">
          <div className="mb-3 text-xs font-medium text-[#ECEFF6]">运行时防护策略</div>
          <div className="grid grid-cols-2 gap-4 text-xs">
            <div>
              <label className="mb-1.5 block text-[11px] text-[#8A94AA]">无操作自动锁定</label>
              <select
                value={autoLock}
                onChange={(e) => setAutoLock(Number(e.target.value))}
                className="w-full rounded-lg border border-white/10 bg-[#0A0D15] px-3 py-2 text-white outline-none"
              >
                {[1, 3, 5, 10, 15, 30].map((m) => (
                  <option key={m} value={m}>
                    {m} 分钟后自动锁库并擦除内存
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1.5 block text-[11px] text-[#8A94AA]">剪贴板密码自动销毁</label>
              <select
                value={clipSecs}
                onChange={(e) => setClipSecs(Number(e.target.value))}
                className="w-full rounded-lg border border-white/10 bg-[#0A0D15] px-3 py-2 text-white outline-none"
              >
                {[10, 15, 20, 30, 60].map((s) => (
                  <option key={s} value={s}>
                    {s} 秒后智能比对清空
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="mt-3 flex items-center justify-between">
            <button
              onClick={handleExportBackup}
              className="flex items-center gap-1.5 rounded-lg border border-[#D8B467]/30 bg-[#D8B467]/10 px-3 py-1.5 text-xs text-[#F2D58B] hover:bg-[#D8B467]/20"
            >
              <Download className="h-3.5 w-3.5" />
              导出加密离线备份 (.aegis)
            </button>
            <button
              onClick={handleSavePrefs}
              disabled={busy}
              className="rounded-lg border border-white/12 bg-[#1A2236] px-3.5 py-1.5 text-xs text-white hover:border-[#D8B467]/50"
            >
              保存策略
            </button>
          </div>
        </div>

        {/* Re-Key / Change Master Password */}
        <form onSubmit={handleRekey} className="space-y-3 rounded-xl border border-white/8 bg-[#0E1320] p-4 text-xs">
          <div className="flex items-center gap-2 font-medium text-[#ECEFF6]">
            <KeyRound className="h-4 w-4 text-[#E7C578]" />
            <span>轮换主密码 / 升级 KDF 强度 / 变更 Keyfile</span>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <input
              type="password"
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              placeholder="输入新主密码（≥10位）"
              className="mono-secret rounded-lg border border-white/10 bg-[#0A0D15] px-3 py-2 text-white outline-none focus:border-[#D8B467]/60"
            />
            <input
              type="password"
              value={confirmNewPw}
              onChange={(e) => setConfirmNewPw(e.target.value)}
              placeholder="再次确认新主密码"
              className="mono-secret rounded-lg border border-white/10 bg-[#0A0D15] px-3 py-2 text-white outline-none focus:border-[#D8B467]/60"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <select
              value={newTier}
              onChange={(e) => setNewTier(e.target.value as KdfTier)}
              className="rounded-lg border border-white/10 bg-[#0A0D15] px-3 py-2 text-white outline-none"
            >
              <option value="standard">Standard (64 MiB · 4 轮)</option>
              <option value="high">High 旗舰 (128 MiB · 4 轮)</option>
              <option value="paranoid">Paranoid 极致 (256 MiB · 6 轮)</option>
            </select>
            <button
              type="button"
              onClick={async () => {
                const picked = await api.pickKeyfile();
                if (picked) setNewKeyfile(picked);
              }}
              className="flex items-center justify-center gap-1.5 rounded-lg border border-white/10 bg-[#151C2C] px-3 py-2 text-[#CFD6E6] hover:text-[#F2D58B]"
            >
              <FileKey2 className="h-3.5 w-3.5" />
              {newKeyfile ? "已选新 Keyfile" : "绑定 Keyfile（可选）"}
            </button>
          </div>
          <button
            type="submit"
            disabled={busy || !newPw}
            className="gold-btn w-full rounded-xl py-2.5 text-xs"
          >
            {busy ? "正在生成新 Salt 并全库重加密..." : "执行主密钥轮换并全库重加密"}
          </button>
        </form>
      </div>
    </div>
  );
};
