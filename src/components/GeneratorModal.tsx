import React, { useEffect, useState } from "react";
import { X, RefreshCw, Copy, Check, ShieldCheck } from "lucide-react";
import { api } from "../lib/tauri";
import type { GeneratedSecret, GeneratorOptions } from "../types/vault";

interface Props {
  open: boolean;
  canApplyToEntry: boolean;
  onClose: () => void;
  onApply: (value: string) => void;
  onCopySecret: (value: string) => Promise<void>;
}

export const GeneratorModal: React.FC<Props> = ({
  open,
  canApplyToEntry,
  onClose,
  onApply,
  onCopySecret,
}) => {
  const [tab, setTab] = useState<"random" | "passphrase">("random");
  const [length, setLength] = useState(24);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(true);

  const [wordCount, setWordCount] = useState(6);
  const [separator, setSeparator] = useState("-");
  const [capitalize, setCapitalize] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);

  const [result, setResult] = useState<GeneratedSecret | null>(null);
  const [copied, setCopied] = useState(false);

  const regenerate = async () => {
    const opts: GeneratorOptions =
      tab === "random"
        ? {
            mode: "random",
            length,
            uppercase,
            lowercase,
            digits,
            symbols,
            exclude_ambiguous: excludeAmbiguous,
          }
        : {
            mode: "passphrase",
            word_count: wordCount,
            separator,
            capitalize,
            include_number: includeNumber,
          };
    try {
      const res = await api.generatePassword(opts);
      setResult(res);
      setCopied(false);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (open) regenerate();
  }, [open, tab, length, uppercase, lowercase, digits, symbols, excludeAmbiguous, wordCount, separator, capitalize, includeNumber]);

  if (!open) return null;

  const strengthCol =
    !result
      ? "#4B5568"
      : result.strength_score < 55
        ? "#F26D7D"
        : result.strength_score < 78
          ? "#E7C578"
          : "#5FD4A2";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/72 backdrop-blur-sm">
      <div className="vault-glass w-full max-w-[520px] rounded-2xl p-6">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-[#F6F1E6]">密码学级 CSPRNG 密码生成器</h3>
            <p className="text-[11px] text-[#838DA3]">基于操作系统硬件熵源（OsRng）无偏随机采样</p>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-[#838DA3] hover:bg-white/6 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Mode Switcher */}
        <div className="mb-4 grid grid-cols-2 gap-1.5 rounded-xl border border-white/8 bg-[#0A0D15] p-1 text-xs">
          <button
            onClick={() => setTab("random")}
            className={`rounded-lg py-2 transition ${
              tab === "random" ? "bg-[#1B2235] font-medium text-[#F2D58B]" : "text-[#8A94AA] hover:text-white"
            }`}
          >
            随机高熵字符密码
          </button>
          <button
            onClick={() => setTab("passphrase")}
            className={`rounded-lg py-2 transition ${
              tab === "passphrase" ? "bg-[#1B2235] font-medium text-[#F2D58B]" : "text-[#8A94AA] hover:text-white"
            }`}
          >
            Diceware 易记助记短语
          </button>
        </div>

        {/* Output Preview */}
        <div className="mb-4 rounded-xl border border-[#D8B467]/25 bg-[#0A0D15] p-4">
          <div className="flex items-center justify-between gap-3">
            <div className="break-all mono-secret text-base font-medium text-[#FFF6DF]">
              {result?.value || "..."}
            </div>
            <button
              onClick={regenerate}
              title="重新生成"
              className="shrink-0 rounded-lg border border-white/10 bg-[#171E2E] p-2 text-[#D8DFEE] hover:border-[#D8B467]/50 hover:text-[#F2D58B]"
            >
              <RefreshCw className="h-4 w-4" />
            </button>
          </div>
          {result && (
            <div className="mt-3">
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/8">
                <div
                  className="h-full rounded-full transition-all"
                  style={{ width: `${result.strength_score}%`, backgroundColor: strengthCol }}
                />
              </div>
              <div className="mt-2 flex items-center justify-between text-[11px]">
                <span className="flex items-center gap-1 font-medium" style={{ color: strengthCol }}>
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {result.strength_label} · {result.entropy_bits} bits 熵值
                </span>
                <span className="text-[#838DA3]">离线抗破解：{result.crack_time_estimate}</span>
              </div>
            </div>
          )}
        </div>

        {/* Controls */}
        {tab === "random" ? (
          <div className="space-y-3.5 text-xs">
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[#B7C0D4]">
                <span>密码长度</span>
                <span className="mono-secret font-semibold text-[#F2D58B]">{length} 位</span>
              </div>
              <input
                type="range"
                min={8}
                max={64}
                value={length}
                onChange={(e) => setLength(Number(e.target.value))}
                className="w-full accent-[#E7C578]"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              {[
                { label: "大写字母 (A-Z)", val: uppercase, set: setUppercase },
                { label: "小写字母 (a-z)", val: lowercase, set: setLowercase },
                { label: "数字 (0-9)", val: digits, set: setDigits },
                { label: "特殊符号 (!@#$...)", val: symbols, set: setSymbols },
              ].map((o) => (
                <label
                  key={o.label}
                  className="flex cursor-pointer items-center gap-2 rounded-xl border border-white/8 bg-[#0E1320] px-3 py-2 text-[#D5DCEB]"
                >
                  <input
                    type="checkbox"
                    checked={o.val}
                    onChange={(e) => o.set(e.target.checked)}
                    className="accent-[#E7C578]"
                  />
                  <span>{o.label}</span>
                </label>
              ))}
            </div>

            <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-white/8 bg-[#0E1320] px-3 py-2 text-[#B8C1D6]">
              <input
                type="checkbox"
                checked={excludeAmbiguous}
                onChange={(e) => setExcludeAmbiguous(e.target.checked)}
                className="accent-[#E7C578]"
              />
              <span>排除易混淆字符（0 / O / 1 / l / I）</span>
            </label>
          </div>
        ) : (
          <div className="space-y-3.5 text-xs">
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[#B7C0D4]">
                <span>词组数量（每词 8 bits 熵）</span>
                <span className="mono-secret font-semibold text-[#F2D58B]">{wordCount} 词</span>
              </div>
              <input
                type="range"
                min={4}
                max={10}
                value={wordCount}
                onChange={(e) => setWordCount(Number(e.target.value))}
                className="w-full accent-[#E7C578]"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-white/8 bg-[#0E1320] px-3 py-2 text-[#D5DCEB]">
                <input
                  type="checkbox"
                  checked={capitalize}
                  onChange={(e) => setCapitalize(e.target.checked)}
                  className="accent-[#E7C578]"
                />
                <span>首字母大写</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-white/8 bg-[#0E1320] px-3 py-2 text-[#D5DCEB]">
                <input
                  type="checkbox"
                  checked={includeNumber}
                  onChange={(e) => setIncludeNumber(e.target.checked)}
                  className="accent-[#E7C578]"
                />
                <span>随机嵌入两位数字</span>
              </label>
            </div>

            <div className="flex items-center justify-between rounded-xl border border-white/8 bg-[#0E1320] px-3 py-2">
              <span className="text-[#B8C1D6]">连接分隔符</span>
              <div className="flex gap-1.5">
                {["-", "_", ".", " "].map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setSeparator(s)}
                    className={`rounded-md px-2.5 py-1 mono-secret text-xs ${
                      separator === s ? "bg-[#E7C578] font-bold text-[#090B10]" : "bg-[#192033] text-[#CFD6E6]"
                    }`}
                  >
                    {s === " " ? "空格" : s}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Footer Actions */}
        <div className="mt-5 flex items-center justify-end gap-2 border-t border-white/8 pt-4">
          <button
            onClick={async () => {
              if (!result) return;
              await onCopySecret(result.value);
              setCopied(true);
            }}
            className="flex items-center gap-1.5 rounded-xl border border-white/12 bg-[#171E2E] px-4 py-2 text-xs text-[#E3E8F3] hover:border-[#D8B467]/45 hover:text-[#F2D58B]"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-[#5FD4A2]" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "已安全复制" : "安全复制"}
          </button>
          {canApplyToEntry && (
            <button
              onClick={() => {
                if (!result) return;
                onApply(result.value);
                onClose();
              }}
              className="gold-btn rounded-xl px-4 py-2 text-xs"
            >
              填入当前编辑框
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
