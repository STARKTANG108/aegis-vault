import React from "react";
import { Search, Plus, Star, Copy, AlertTriangle } from "lucide-react";
import { CATEGORY_META, type EntrySummary } from "../types/vault";

interface Props {
  entries: EntrySummary[];
  selectedId: string | null;
  search: string;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  onSearchChange: (v: string) => void;
  onSelect: (id: string) => void;
  onNewEntry: () => void;
  onQuickCopyPassword: (id: string) => void;
}

export const EntryList: React.FC<Props> = ({
  entries,
  selectedId,
  search,
  searchInputRef,
  onSearchChange,
  onSelect,
  onNewEntry,
  onQuickCopyPassword,
}) => {
  const dotColor = (score: number) =>
    score < 55 ? "#F26D7D" : score < 78 ? "#E7C578" : "#5FD4A2";

  return (
    <section className="flex h-full w-[310px] shrink-0 flex-col border-r border-white/8 bg-[#0E121D]">
      {/* Search + Add bar */}
      <div className="flex items-center gap-2 border-b border-white/8 p-3">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-[#6F788E]" />
          <input
            ref={searchInputRef}
            type="text"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="搜索标题、账号、标签 (⌘K)"
            className="w-full rounded-xl border border-white/8 bg-[#090C14] py-2 pr-3 pl-8.5 text-xs text-white outline-none transition placeholder:text-[#5F687E] focus:border-[#D8B467]/55"
          />
        </div>
        <button
          onClick={onNewEntry}
          title="新建密码条目 (⌘N)"
          className="gold-btn flex h-8 w-8 shrink-0 items-center justify-center rounded-xl transition"
        >
          <Plus className="h-4 w-4" />
        </button>
      </div>

      {/* Entry Items */}
      <div className="flex-1 space-y-1 overflow-y-auto p-2">
        {entries.length === 0 ? (
          <div className="flex h-64 flex-col items-center justify-center px-6 text-center">
            <div className="mb-2 text-xs font-medium text-[#8B95AC]">
              {search ? "没有匹配的加密条目" : "当前分类暂无密码条目"}
            </div>
            <p className="mb-4 text-[11px] text-[#5F687E]">
              点击右上角「+」创建你的第一条高强度加密凭据
            </p>
            {!search && (
              <button
                onClick={onNewEntry}
                className="rounded-lg border border-[#D8B467]/35 bg-[#D8B467]/12 px-3 py-1.5 text-xs text-[#F2D58B] hover:bg-[#D8B467]/20"
              >
                + 新建凭据
              </button>
            )}
          </div>
        ) : (
          entries.map((item) => {
            const active = selectedId === item.id;
            const cat = CATEGORY_META[item.category];
            return (
              <div
                key={item.id}
                onClick={() => onSelect(item.id)}
                className={`group relative flex cursor-pointer items-center gap-3 rounded-xl border px-3 py-2.5 transition ${
                  active
                    ? "border-[#D8B467]/40 bg-[#182034]"
                    : "border-transparent hover:bg-white/[0.035]"
                }`}
              >
                {/* Initials Avatar */}
                <div
                  className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-white/10 text-xs font-bold"
                  style={{
                    backgroundColor: `${cat.color}18`,
                    color: cat.color,
                  }}
                >
                  {item.title.slice(0, 2).toUpperCase()}
                </div>

                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate text-xs font-medium text-[#F2F4F9]">
                      {item.title}
                    </span>
                    {item.favorite && (
                      <Star className="h-3 w-3 shrink-0 fill-[#E7C578] text-[#E7C578]" />
                    )}
                    {(item.strength_score < 55 || item.is_reused) && item.password_len > 0 && (
                      <AlertTriangle className="h-3 w-3 shrink-0 text-[#F26D7D]" />
                    )}
                  </div>
                  <div className="mt-0.5 flex items-center gap-2 text-[11px] text-[#7E88A0]">
                    <span className="truncate">{item.username || cat.label}</span>
                    {item.password_len > 0 && (
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{ backgroundColor: dotColor(item.strength_score) }}
                        title={`${item.strength_label} (${item.entropy_bits} bits)`}
                      />
                    )}
                  </div>
                </div>

                {/* Hover Quick Copy */}
                {item.password_len > 0 && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onQuickCopyPassword(item.id);
                    }}
                    title="安全复制密码（自动倒计时清空）"
                    className="rounded-lg border border-white/8 bg-[#0C101A] p-1.5 text-[#9AA4BA] opacity-0 transition hover:border-[#D8B467]/45 hover:text-[#F2D58B] group-hover:opacity-100"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
};
