import React from "react";
import { ShieldCheck, Trash2 } from "lucide-react";

interface Props {
  secondsLeft: number;
  label: string;
  onClearNow: () => void;
}

export const ClipboardToast: React.FC<Props> = ({ secondsLeft, label, onClearNow }) => {
  if (secondsLeft <= 0) return null;
  return (
    <div className="fixed right-5 bottom-5 z-50 flex items-center gap-3 rounded-xl border border-[#5FD4A2]/35 bg-[#0F1724]/95 px-4 py-2.5 text-xs shadow-2xl backdrop-blur-md">
      <ShieldCheck className="h-4 w-4 text-[#5FD4A2]" />
      <span className="text-[#E9F0FA]">
        已复制{label} · 剪贴板将在{" "}
        <span className="mono-secret font-semibold text-[#F2D58B]">{secondsLeft}s</span> 后自动清空
      </span>
      <button
        onClick={onClearNow}
        className="flex items-center gap-1 rounded-lg border border-white/12 bg-white/6 px-2 py-1 text-[11px] text-[#CFD6E6] hover:border-[#F26D7D]/45 hover:text-[#FCA5AF]"
      >
        <Trash2 className="h-3 w-3" />
        立即清空
      </button>
    </div>
  );
};
