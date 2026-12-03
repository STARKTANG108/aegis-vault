import React, { useEffect, useState } from "react";
import {
  Copy,
  Eye,
  EyeOff,
  Star,
  Pencil,
  Trash2,
  Wand2,
  Globe,
  Clock,
  ShieldCheck,
  AlertTriangle,
  History,
  Save,
  X,
  Lock,
} from "lucide-react";
import { api } from "../lib/tauri";
import {
  CATEGORY_META,
  type Category,
  type EntrySecret,
  type EntrySummary,
  type PasswordStrength,
  type UpsertEntryInput,
} from "../types/vault";

interface Props {
  entry: EntrySummary | null;
  editing: boolean;
  isCreating: boolean;
  pendingGeneratedPassword: string | null;
  onClearPendingGenerated: () => void;
  onStartEdit: () => void;
  onCancelEdit: () => void;
  onSave: (input: UpsertEntryInput) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onToggleFavorite: (id: string) => Promise<void>;
  onCopyField: (id: string, field: "password" | "username" | "url") => Promise<void>;
  onCopyRaw: (value: string) => Promise<void>;
  onOpenGeneratorForInput: () => void;
}

function fmtDate(ts: number): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export const EntryDetail: React.FC<Props> = ({
  entry,
  editing,
  isCreating,
  pendingGeneratedPassword,
  onClearPendingGenerated,
  onStartEdit,
  onCancelEdit,
  onSave,
  onDelete,
  onToggleFavorite,
  onCopyField,
  onCopyRaw,
  onOpenGeneratorForInput,
}) => {
  const [secret, setSecret] = useState<EntrySecret | null>(null);
  const [revealed, setRevealed] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Form state
  const [title, setTitle] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [url, setUrl] = useState("");
  const [notes, setNotes] = useState("");
  const [category, setCategory] = useState<Category>("login");
  const [tagsText, setTagsText] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [showEditPw, setShowEditPw] = useState(false);
  const [pwStrength, setPwStrength] = useState<PasswordStrength | null>(null);
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState("");

  // Reset reveal state whenever selected entry changes (never leave plaintext lingering!)
  useEffect(() => {
    setSecret(null);
    setRevealed(false);
    setShowHistory(false);
    setConfirmDelete(false);
    setFormErr("");
  }, [entry?.id, isCreating]);

  // Populate form when entering edit / create mode
  useEffect(() => {
    if (isCreating) {
      setTitle("");
      setUsername("");
      setPassword("");
      setUrl("");
      setNotes("");
      setCategory("login");
      setTagsText("");
      setFavorite(false);
      setShowEditPw(true);
    } else if (editing && entry) {
      setTitle(entry.title);
      setUsername(entry.username);
      setUrl(entry.url);
      setCategory(entry.category);
      setTagsText(entry.tags.join(", "));
      setFavorite(entry.favorite);
      setShowEditPw(false);
      api
        .getEntrySecret(entry.id)
        .then((s) => {
          setSecret(s);
          setPassword(s.password);
          setNotes(s.notes);
        })
        .catch(() => {});
    }
  }, [editing, isCreating, entry?.id]);

  // Apply generated password from modal
  useEffect(() => {
    if (pendingGeneratedPassword && (editing || isCreating)) {
      setPassword(pendingGeneratedPassword);
      setShowEditPw(true);
      onClearPendingGenerated();
    }
  }, [pendingGeneratedPassword, editing, isCreating]);

  // Live strength check while editing
  useEffect(() => {
    if (!(editing || isCreating) || !password) {
      setPwStrength(null);
      return;
    }
    const t = setTimeout(() => {
      api.checkPasswordStrength(password).then(setPwStrength).catch(() => {});
    }, 100);
    return () => clearTimeout(t);
  }, [password, editing, isCreating]);

  const handleRevealToggle = async () => {
    if (!entry) return;
    if (revealed) {
      setRevealed(false);
      return;
    }
    if (!secret) {
      const s = await api.getEntrySecret(entry.id);
      setSecret(s);
    }
    setRevealed(true);
  };

  const handleLoadHistory = async () => {
    if (!entry) return;
    if (!secret) {
      const s = await api.getEntrySecret(entry.id);
      setSecret(s);
    }
    setShowHistory((v) => !v);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormErr("");
    if (!title.trim()) {
      setFormErr("请输入条目标题");
      return;
    }
    setSaving(true);
    try {
      await onSave({
        id: isCreating ? null : entry?.id ?? null,
        title,
        username,
        password,
        url,
        notes,
        category,
        tags: tagsText
          .split(/[,，]/)
          .map((t) => t.trim())
          .filter(Boolean),
        favorite,
      });
    } catch (err) {
      setFormErr(String(err));
    } finally {
      setSaving(false);
    }
  };

  // Empty placeholder state
  if (!entry && !isCreating) {
    return (
      <main className="flex flex-1 flex-col items-center justify-center bg-[#090B10] px-10 text-center">
        <div className="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl border border-[#D8B467]/25 bg-[#121725]">
          <Lock className="h-7 w-7 text-[#E7C578]" />
        </div>
        <h2 className="text-base font-medium text-[#ECEFF6]">AegisVault 加密空间已就绪</h2>
        <p className="mt-2 max-w-md text-xs leading-relaxed text-[#7E879E]">
          所有条目在磁盘上均经过 Argon2id + HKDF-SHA512 + XChaCha20-Poly1305 × AES-256-GCM 级联双认证加密与 4 KiB 隐藏长度填充。选择左侧条目查看，或按 <kbd className="rounded bg-white/10 px-1.5 py-0.5 text-[#E7C578]">⌘N</kbd> 新建。
        </p>
      </main>
    );
  }

  // Edit / Create Form
  if (editing || isCreating) {
    const sc = !pwStrength
      ? "#4B5568"
      : pwStrength.score < 55
        ? "#F26D7D"
        : pwStrength.score < 78
          ? "#E7C578"
          : "#5FD4A2";

    return (
      <main className="flex flex-1 flex-col overflow-y-auto bg-[#090B10] p-7">
        <form onSubmit={handleSubmit} className="mx-auto w-full max-w-2xl space-y-5">
          <div className="flex items-center justify-between border-b border-white/8 pb-4">
            <h2 className="text-lg font-semibold text-[#F6F2E9]">
              {isCreating ? "新建加密凭据" : "编辑凭据"}
            </h2>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onCancelEdit}
                className="flex items-center gap-1 rounded-xl border border-white/10 bg-[#141926] px-3.5 py-2 text-xs text-[#B6BFD3] hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
                取消
              </button>
              <button
                type="submit"
                disabled={saving}
                className="gold-btn flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs"
              >
                <Save className="h-3.5 w-3.5" />
                {saving ? "加密写入中..." : "加密保存"}
              </button>
            </div>
          </div>

          {formErr && (
            <div className="rounded-xl border border-[#F26D7D]/35 bg-[#F26D7D]/10 px-3.5 py-2.5 text-xs text-[#FCA5AF]">
              {formErr}
            </div>
          )}

          <div className="grid grid-cols-3 gap-4">
            <div className="col-span-2">
              <label className="mb-1.5 block text-xs text-[#9AA4BA]">标题 *</label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="例如：GitHub 主账号 / 招商银行"
                className="w-full rounded-xl border border-white/10 bg-[#101522] px-3.5 py-2.5 text-sm text-white outline-none focus:border-[#D8B467]/60"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs text-[#9AA4BA]">分类</label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as Category)}
                className="w-full rounded-xl border border-white/10 bg-[#101522] px-3 py-2.5 text-sm text-white outline-none focus:border-[#D8B467]/60"
              >
                {(Object.keys(CATEGORY_META) as Category[]).map((k) => (
                  <option key={k} value={k}>
                    {CATEGORY_META[k].label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="mb-1.5 block text-xs text-[#9AA4BA]">用户名 / 邮箱 / 账号</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="user@example.com"
                className="mono-secret w-full rounded-xl border border-white/10 bg-[#101522] px-3.5 py-2.5 text-sm text-white outline-none focus:border-[#D8B467]/60"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs text-[#9AA4BA]">网址 / 应用地址</label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://..."
                className="mono-secret w-full rounded-xl border border-white/10 bg-[#101522] px-3.5 py-2.5 text-sm text-white outline-none focus:border-[#D8B467]/60"
              />
            </div>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="text-[#9AA4BA]">密码 / 密钥（保存后自动加密并留存历史版本）</span>
              <button
                type="button"
                onClick={onOpenGeneratorForInput}
                className="flex items-center gap-1 text-[#E7C578] hover:underline"
              >
                <Wand2 className="h-3.5 w-3.5" />
                使用高熵密码生成器
              </button>
            </div>
            <div className="relative">
              <input
                type={showEditPw ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="输入或生成高强度随机密码"
                className="mono-secret w-full rounded-xl border border-white/10 bg-[#101522] py-2.5 pr-10 pl-3.5 text-sm text-white outline-none focus:border-[#D8B467]/60"
              />
              <button
                type="button"
                onClick={() => setShowEditPw((v) => !v)}
                className="absolute top-1/2 right-3 -translate-y-1/2 text-[#7B8499] hover:text-[#E7C578]"
              >
                {showEditPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {pwStrength && (
              <div className="mt-2 flex items-center gap-3">
                <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-white/8">
                  <div
                    className="h-full rounded-full transition-all"
                    style={{ width: `${pwStrength.score}%`, backgroundColor: sc }}
                  />
                </div>
                <span className="text-[11px] font-medium" style={{ color: sc }}>
                  {pwStrength.label} · {pwStrength.entropy_bits} bits
                </span>
              </div>
            )}
          </div>

          <div>
            <label className="mb-1.5 block text-xs text-[#9AA4BA]">标签（逗号分隔）</label>
            <input
              type="text"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="工作, 核心账号, 2FA已开"
              className="w-full rounded-xl border border-white/10 bg-[#101522] px-3.5 py-2 text-xs text-white outline-none focus:border-[#D8B467]/60"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs text-[#9AA4BA]">
              加密备注（恢复码、安全问题、私钥片段等）
            </label>
            <textarea
              rows={5}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="所有备注内容同样受双层级联认证加密保护..."
              className="mono-secret w-full resize-none rounded-xl border border-white/10 bg-[#101522] p-3.5 text-xs leading-relaxed text-white outline-none focus:border-[#D8B467]/60"
            />
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-[#C2CADE]">
            <input
              type="checkbox"
              checked={favorite}
              onChange={(e) => setFavorite(e.target.checked)}
              className="accent-[#E7C578]"
            />
            <span>标记为星标常用凭据</span>
          </label>
        </form>
      </main>
    );
  }

  // Read-Only View Mode (Entry is guaranteed non-null here)
  const item = entry!;
  const cat = CATEGORY_META[item.category];
  const strengthCol =
    item.strength_score < 55 ? "#F26D7D" : item.strength_score < 78 ? "#E7C578" : "#5FD4A2";

  return (
    <main className="flex flex-1 flex-col overflow-y-auto bg-[#090B10] p-7">
      <div className="mx-auto w-full max-w-2xl space-y-5">
        {/* Top Entry Header */}
        <div className="flex items-start justify-between gap-4 border-b border-white/8 pb-5">
          <div className="flex items-center gap-4">
            <div
              className="flex h-13 w-13 items-center justify-center rounded-2xl border border-white/10 text-base font-bold"
              style={{ backgroundColor: `${cat.color}1C`, color: cat.color }}
            >
              {item.title.slice(0, 2).toUpperCase()}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-xl font-semibold text-[#F6F2E9]">{item.title}</h2>
                <span
                  className="rounded-md px-2 py-0.5 text-[10px] font-medium"
                  style={{ backgroundColor: `${cat.color}1F`, color: cat.color }}
                >
                  {cat.label}
                </span>
              </div>
              <div className="mt-1 flex items-center gap-3 text-[11px] text-[#7D879F]">
                <span className="flex items-center gap-1">
                  <Clock className="h-3 w-3" />
                  更新于 {fmtDate(item.updated_at)}
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              onClick={() => onToggleFavorite(item.id)}
              className="rounded-xl border border-white/10 bg-[#121725] p-2 text-[#9AA4BA] transition hover:border-[#D8B467]/40 hover:text-[#E7C578]"
              title="切换星标"
            >
              <Star className={`h-4 w-4 ${item.favorite ? "fill-[#E7C578] text-[#E7C578]" : ""}`} />
            </button>
            <button
              onClick={onStartEdit}
              className="flex items-center gap-1.5 rounded-xl border border-white/10 bg-[#121725] px-3 py-2 text-xs text-[#DCE2F0] transition hover:border-[#D8B467]/45 hover:text-[#F2D58B]"
            >
              <Pencil className="h-3.5 w-3.5" />
              编辑
            </button>
            {!confirmDelete ? (
              <button
                onClick={() => setConfirmDelete(true)}
                className="rounded-xl border border-white/10 bg-[#121725] p-2 text-[#8D96AA] transition hover:border-[#F26D7D]/45 hover:text-[#F26D7D]"
                title="删除条目"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            ) : (
              <button
                onClick={() => onDelete(item.id)}
                className="rounded-xl border border-[#F26D7D]/50 bg-[#F26D7D]/20 px-3 py-2 text-xs font-medium text-[#FCA5AF] hover:bg-[#F26D7D]/30"
              >
                确认删除
              </button>
            )}
          </div>
        </div>

        {/* Security Alerts if Weak or Reused */}
        {(item.strength_score < 55 || item.is_reused) && item.password_len > 0 && (
          <div className="flex items-center gap-2.5 rounded-xl border border-[#F26D7D]/30 bg-[#F26D7D]/10 px-4 py-3 text-xs text-[#FCA5AF]">
            <AlertTriangle className="h-4 w-4 shrink-0 text-[#F26D7D]" />
            <span>
              {item.is_reused && item.strength_score < 55
                ? "安全告警：该密码强度较弱且在多个账号间重复使用，建议立刻点击编辑更换高熵随机密码。"
                : item.is_reused
                  ? "安全提示：该密码在保险库内有其他条目重复使用，建议为每个账号独立生成密码。"
                  : "安全提示：该密码熵值偏低，建议升级为 18 位以上随机密码。"}
            </span>
          </div>
        )}

        {/* Fields Card */}
        <div className="space-y-3 rounded-2xl border border-white/8 bg-[#101420] p-5">
          {/* Username */}
          <div className="flex items-center justify-between gap-4 border-b border-white/6 pb-3.5">
            <div className="min-w-0 flex-1">
              <div className="text-[11px] text-[#7D879F]">账号 / 用户名</div>
              <div className="mt-1 truncate mono-secret text-sm text-[#EEF2FA]">
                {item.username || "未填写"}
              </div>
            </div>
            {item.username && (
              <button
                onClick={() => onCopyField(item.id, "username")}
                className="flex items-center gap-1.5 rounded-lg border border-white/10 bg-[#171E2E] px-2.5 py-1.5 text-xs text-[#D5DCEB] hover:border-[#D8B467]/40 hover:text-[#F2D58B]"
              >
                <Copy className="h-3.5 w-3.5" />
                复制
              </button>
            )}
          </div>

          {/* Password (Always Masked by Default, On-Demand IPC Reveal) */}
          <div className="border-b border-white/6 pb-4">
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 text-[11px] text-[#7D879F]">
                  <span>密码（按需解密）</span>
                  {item.password_len > 0 && (
                    <span
                      className="rounded px-1.5 py-0.5 text-[10px] font-medium"
                      style={{ backgroundColor: `${strengthCol}1F`, color: strengthCol }}
                    >
                      {item.strength_label} · {item.entropy_bits} bits
                    </span>
                  )}
                </div>
                <div className="mt-1.5 break-all mono-secret text-sm text-[#FFF6DF]">
                  {item.password_len === 0
                    ? "未设置密码"
                    : revealed && secret
                      ? secret.password
                      : "•".repeat(Math.min(24, Math.max(12, item.password_len)))}
                </div>
              </div>
              {item.password_len > 0 && (
                <div className="flex shrink-0 items-center gap-1.5">
                  <button
                    onClick={handleRevealToggle}
                    className="flex items-center gap-1 rounded-lg border border-white/10 bg-[#171E2E] px-2.5 py-1.5 text-xs text-[#D5DCEB] hover:text-white"
                  >
                    {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    {revealed ? "隐藏" : "显示"}
                  </button>
                  <button
                    onClick={() => onCopyField(item.id, "password")}
                    className="gold-btn flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs"
                  >
                    <Copy className="h-3.5 w-3.5" />
                    安全复制
                  </button>
                </div>
              )}
            </div>
            {item.password_len > 0 && (
              <div className="mt-2.5 h-1 w-full overflow-hidden rounded-full bg-white/8">
                <div
                  className="h-full rounded-full"
                  style={{ width: `${item.strength_score}%`, backgroundColor: strengthCol }}
                />
              </div>
            )}
          </div>

          {/* URL */}
          {item.url && (
            <div className="flex items-center justify-between gap-4 border-b border-white/6 pb-3.5">
              <div className="min-w-0 flex-1">
                <div className="text-[11px] text-[#7D879F]">网址</div>
                <div className="mt-1 flex items-center gap-1.5 truncate mono-secret text-xs text-[#8BB3FF]">
                  <Globe className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{item.url}</span>
                </div>
              </div>
              <button
                onClick={() => onCopyField(item.id, "url")}
                className="flex items-center gap-1 rounded-lg border border-white/10 bg-[#171E2E] px-2.5 py-1.5 text-xs text-[#D5DCEB] hover:text-[#F2D58B]"
              >
                <Copy className="h-3.5 w-3.5" />
                复制
              </button>
            </div>
          )}

          {/* Encrypted Notes */}
          {item.has_notes && (
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] text-[#7D879F]">
                <span>加密安全备注</span>
                {!revealed && (
                  <button
                    onClick={handleRevealToggle}
                    className="text-[#E7C578] hover:underline"
                  >
                    点击解密查看
                  </button>
                )}
              </div>
              <div className="rounded-xl border border-white/6 bg-[#0A0D16] p-3.5 mono-secret text-xs leading-relaxed whitespace-pre-wrap text-[#CFD6E5]">
                {revealed && secret ? secret.notes : "••••••••••••（已隐藏保护，点击上方「显示」按需解密）"}
              </div>
            </div>
          )}

          {/* Tags */}
          {item.tags.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {item.tags.map((t) => (
                <span
                  key={t}
                  className="rounded-md border border-white/8 bg-[#171D2D] px-2 py-0.5 text-[11px] text-[#B3BCD0]"
                >
                  #{t}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* Password History Section */}
        <div className="rounded-2xl border border-white/8 bg-[#101420]/70 p-4">
          <button
            type="button"
            onClick={handleLoadHistory}
            className="flex w-full items-center justify-between text-xs text-[#9AA4BA] hover:text-white"
          >
            <span className="flex items-center gap-2">
              <History className="h-4 w-4 text-[#E7C578]" />
              <span>历史密码变更记录（自动加密留存最近 5 次）</span>
            </span>
            <span className="text-[11px] text-[#7D879F]">{showHistory ? "收起" : "展开"}</span>
          </button>
          {showHistory && secret && (
            <div className="mt-3 space-y-2 border-t border-white/6 pt-3">
              {secret.password_history.length === 0 ? (
                <div className="text-xs text-[#6E778E]">暂无历史变更记录</div>
              ) : (
                secret.password_history.map((h, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between rounded-lg bg-[#0A0D16] px-3 py-2 text-xs"
                  >
                    <div>
                      <div className="mono-secret text-[#D9DFEC]">{h.password}</div>
                      <div className="mt-0.5 text-[10px] text-[#6E778E]">
                        替换于 {fmtDate(h.changed_at)}
                      </div>
                    </div>
                    <button
                      onClick={() => onCopyRaw(h.password)}
                      className="rounded-md border border-white/10 px-2 py-1 text-[11px] text-[#9AA4BA] hover:text-[#E7C578]"
                    >
                      复制
                    </button>
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        <div className="flex items-center justify-center gap-2 text-[11px] text-[#667088]">
          <ShieldCheck className="h-3.5 w-3.5 text-[#5FD4A2]" />
          <span>单条目按需解密 · 离开条目自动重新遮蔽 · 绝不写入浏览器本地缓存</span>
        </div>
      </div>
    </main>
  );
};
