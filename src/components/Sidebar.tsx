import React from "react";
import {
  Shield,
  Star,
  Globe,
  Landmark,
  Terminal,
  MessageSquare,
  FileText,
  Folder,
  Wand2,
  Settings,
  Lock,
  AlertTriangle,
  Layers,
  ShieldCheck,
} from "lucide-react";
import type { Category, VaultOverview } from "../types/vault";

export type FilterKey = "all" | "favorites" | "weak" | "reused" | Category;

interface Props {
  overview: VaultOverview;
  activeFilter: FilterKey;
  counts: Record<FilterKey, number>;
  onSelectFilter: (f: FilterKey) => void;
  onOpenGenerator: () => void;
  onOpenSettings: () => void;
  onLock: () => void;
}

const CAT_ITEMS: { key: Category; label: string; icon: React.ReactNode }[] = [
  { key: "login", label: "网站登录", icon: <Globe className="h-4 w-4" /> },
  { key: "finance", label: "银行金融", icon: <Landmark className="h-4 w-4" /> },
  { key: "dev_key", label: "开发密钥 / API", icon: <Terminal className="h-4 w-4" /> },
  { key: "social", label: "社交账号", icon: <MessageSquare className="h-4 w-4" /> },
  { key: "note", label: "安全笔记", icon: <FileText className="h-4 w-4" /> },
  { key: "other", label: "其他凭据", icon: <Folder className="h-4 w-4" /> },
];

export const Sidebar: React.FC<Props> = ({
  overview,
  activeFilter,
  counts,
  onSelectFilter,
  onOpenGenerator,
  onOpenSettings,
  onLock,
}) => {
  const navBtn = (key: FilterKey, label: string, icon: React.ReactNode, warn?: boolean) => {
    const active = activeFilter === key;
    const n = counts[key] ?? 0;
    return (
      <button
        key={key}
        onClick={() => onSelectFilter(key)}
        className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs transition ${
          active
            ? "border border-[#D8B467]/30 bg-[#D8B467]/12 font-medium text-[#F5DB9A]"
            : "border border-transparent text-[#9AA3B8] hover:bg-white/4 hover:text-[#E8EDF7]"
        }`}
      >
        <span className="flex items-center gap-2.5">
          <span className={active ? "text-[#E7C578]" : warn && n > 0 ? "text-[#F26D7D]" : "text-[#717B93]"}>
            {icon}
          </span>
          <span>{label}</span>
        </span>
        <span
          className={`rounded-md px-1.5 py-0.5 text-[10px] ${
            warn && n > 0
              ? "bg-[#F26D7D]/18 font-semibold text-[#FCA5AF]"
              : active
                ? "bg-[#D8B467]/20 text-[#F5DB9A]"
                : "text-[#6D768B]"
          }`}
        >
          {n}
        </span>
      </button>
    );
  };

  return (
    <aside className="flex h-full w-[236px] shrink-0 flex-col border-r border-white/8 bg-[#0C0F18] p-3.5">
      {/* Brand / Vault Status */}
      <div className="mb-4 rounded-xl border border-[#D8B467]/20 bg-[#121725] p-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#D8B467]/35 bg-[#1B2235]">
            <Shield className="h-4 w-4 text-[#E7C578]" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm font-semibold text-[#F6F1E6]">{overview.vault_name}</div>
            <div className="flex items-center gap-1 text-[10px] text-[#5FD4A2]">
              <ShieldCheck className="h-3 w-3" />
              <span>已双重加密 · 离线保护</span>
            </div>
          </div>
        </div>
      </div>

      {/* Main Nav */}
      <div className="flex-1 space-y-4 overflow-y-auto pr-0.5">
        <div className="space-y-1">
          {navBtn("all", "全部条目", <Layers className="h-4 w-4" />)}
          {navBtn("favorites", "星标收藏", <Star className="h-4 w-4" />)}
        </div>

        <div>
          <div className="mb-1.5 px-3 text-[10px] font-medium tracking-wider text-[#5F687E] uppercase">
            分类目录
          </div>
          <div className="space-y-1">
            {CAT_ITEMS.map((c) => navBtn(c.key, c.label, c.icon))}
          </div>
        </div>

        <div>
          <div className="mb-1.5 px-3 text-[10px] font-medium tracking-wider text-[#5F687E] uppercase">
            本地密码体检
          </div>
          <div className="space-y-1">
            {navBtn("weak", "弱密码告警", <AlertTriangle className="h-4 w-4" />, true)}
            {navBtn("reused", "重复使用密码", <AlertTriangle className="h-4 w-4" />, true)}
          </div>
        </div>
      </div>

      {/* Bottom Utility Actions */}
      <div className="mt-3 space-y-1.5 border-t border-white/8 pt-3">
        <button
          onClick={onOpenGenerator}
          className="flex w-full items-center justify-between rounded-xl border border-[#D8B467]/25 bg-[#D8B467]/10 px-3 py-2 text-xs font-medium text-[#F2D58B] transition hover:bg-[#D8B467]/18"
        >
          <span className="flex items-center gap-2">
            <Wand2 className="h-4 w-4" />
            <span>密码生成器</span>
          </span>
          <kbd className="rounded bg-black/30 px-1.5 py-0.5 text-[10px] text-[#CBB582]">⌘G</kbd>
        </button>

        <button
          onClick={onOpenSettings}
          className="flex w-full items-center gap-2 rounded-xl px-3 py-2 text-xs text-[#9AA3B8] transition hover:bg-white/5 hover:text-white"
        >
          <Settings className="h-4 w-4 text-[#737E96]" />
          <span>加密设置与备份</span>
        </button>

        <button
          onClick={onLock}
          className="flex w-full items-center justify-between rounded-xl border border-[#F26D7D]/20 bg-[#F26D7D]/8 px-3 py-2 text-xs font-medium text-[#FCA5AF] transition hover:bg-[#F26D7D]/16"
        >
          <span className="flex items-center gap-2">
            <Lock className="h-4 w-4" />
            <span>立即锁定并擦除内存</span>
          </span>
          <kbd className="rounded bg-black/30 px-1.5 py-0.5 text-[10px]">⌘L</kbd>
        </button>
      </div>
    </aside>
  );
};
