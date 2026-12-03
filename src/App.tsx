import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "./lib/tauri";
import type { EntrySummary, UpsertEntryInput, VaultOverview } from "./types/vault";
import { UnlockScreen } from "./components/UnlockScreen";
import { Sidebar, type FilterKey } from "./components/Sidebar";
import { EntryList } from "./components/EntryList";
import { EntryDetail } from "./components/EntryDetail";
import { GeneratorModal } from "./components/GeneratorModal";
import { SecurityModal } from "./components/SecurityModal";
import { ClipboardToast } from "./components/ClipboardToast";

export default function App() {
  const [overview, setOverview] = useState<VaultOverview | null>(null);
  const [entries, setEntries] = useState<EntrySummary[]>([]);
  const [activeFilter, setActiveFilter] = useState<FilterKey>("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [isCreating, setIsCreating] = useState(false);

  const [genOpen, setGenOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [pendingGenPw, setPendingGenPw] = useState<string | null>(null);

  const [clipSeconds, setClipSeconds] = useState(0);
  const [clipLabel, setClipLabel] = useState("密码");

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const lastActivityRef = useRef<number>(Date.now());

  const refreshData = useCallback(async () => {
    const [ov, list] = await Promise.all([api.getOverview(), api.listEntries()]);
    setOverview(ov);
    setEntries(list);
  }, []);

  const handleLock = useCallback(async () => {
    try {
      await api.lockVault();
    } finally {
      setOverview(null);
      setEntries([]);
      setSelectedId(null);
      setEditing(false);
      setIsCreating(false);
      setGenOpen(false);
      setSettingsOpen(false);
      setClipSeconds(0);
    }
  }, []);

  // Idle Auto-Lock Watchdog
  useEffect(() => {
    if (!overview) return;
    lastActivityRef.current = Date.now();
    const touch = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener("mousemove", touch);
    window.addEventListener("keydown", touch);
    window.addEventListener("mousedown", touch);

    const timer = window.setInterval(() => {
      const idleMs = Date.now() - lastActivityRef.current;
      if (idleMs >= overview.auto_lock_minutes * 60 * 1000) {
        handleLock();
      }
    }, 5000);

    return () => {
      window.removeEventListener("mousemove", touch);
      window.removeEventListener("keydown", touch);
      window.removeEventListener("mousedown", touch);
      window.clearInterval(timer);
    };
  }, [overview?.auto_lock_minutes, overview !== null, handleLock]);

  // Global macOS / Desktop Shortcuts (⌘L Lock, ⌘N New, ⌘G Generator, ⌘K Search)
  useEffect(() => {
    if (!overview) return;
    const onKey = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey)) return;
      const k = e.key.toLowerCase();
      if (k === "l") {
        e.preventDefault();
        handleLock();
      } else if (k === "n") {
        e.preventDefault();
        setIsCreating(true);
        setEditing(false);
      } else if (k === "g") {
        e.preventDefault();
        setGenOpen((v) => !v);
      } else if (k === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [overview !== null, handleLock]);

  // Clipboard countdown timer
  useEffect(() => {
    if (clipSeconds <= 0) return;
    const id = window.setTimeout(() => setClipSeconds((s) => Math.max(0, s - 1)), 1000);
    return () => window.clearTimeout(id);
  }, [clipSeconds]);

  const counts = useMemo<Record<FilterKey, number>>(() => {
    const c: Record<FilterKey, number> = {
      all: entries.length,
      favorites: 0,
      weak: 0,
      reused: 0,
      login: 0,
      finance: 0,
      dev_key: 0,
      social: 0,
      note: 0,
      other: 0,
    };
    for (const e of entries) {
      c[e.category] += 1;
      if (e.favorite) c.favorites += 1;
      if (e.password_len > 0 && e.strength_score < 55) c.weak += 1;
      if (e.is_reused) c.reused += 1;
    }
    return c;
  }, [entries]);

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((e) => {
      if (activeFilter === "favorites" && !e.favorite) return false;
      if (activeFilter === "weak" && !(e.password_len > 0 && e.strength_score < 55)) return false;
      if (activeFilter === "reused" && !e.is_reused) return false;
      if (
        !["all", "favorites", "weak", "reused"].includes(activeFilter) &&
        e.category !== activeFilter
      ) {
        return false;
      }
      if (!q) return true;
      return (
        e.title.toLowerCase().includes(q) ||
        e.username.toLowerCase().includes(q) ||
        e.url.toLowerCase().includes(q) ||
        e.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [entries, activeFilter, search]);

  const selectedEntry = useMemo(
    () => entries.find((e) => e.id === selectedId) ?? null,
    [entries, selectedId]
  );

  const handleUnlocked = async (ov: VaultOverview) => {
    setOverview(ov);
    const list = await api.listEntries();
    setEntries(list);
    if (list.length > 0) setSelectedId(list[0].id);
  };

  const handleSaveEntry = async (input: UpsertEntryInput) => {
    const savedId = await api.upsertEntry(input);
    await refreshData();
    setSelectedId(savedId);
    setEditing(false);
    setIsCreating(false);
  };

  const handleDeleteEntry = async (id: string) => {
    await api.deleteEntry(id);
    await refreshData();
    setSelectedId(null);
    setEditing(false);
  };

  const handleToggleFavorite = async (id: string) => {
    await api.toggleFavorite(id);
    await refreshData();
  };

  const handleCopyField = async (id: string, field: "password" | "username" | "url") => {
    const secs = await api.copyEntryField(id, field);
    setClipLabel(field === "password" ? "密码" : field === "username" ? "账号" : "网址");
    setClipSeconds(secs);
  };

  const handleCopyRaw = async (val: string) => {
    const secs = await api.copyRawSecret(val);
    setClipLabel("密钥");
    setClipSeconds(secs);
  };

  const handleClearClipboard = async () => {
    await api.clearClipboardNow();
    setClipSeconds(0);
  };

  if (!overview) {
    return <UnlockScreen onUnlocked={handleUnlocked} />;
  }

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#090B10] text-[#EDF0F7]">
      <Sidebar
        overview={overview}
        activeFilter={activeFilter}
        counts={counts}
        onSelectFilter={(f) => {
          setActiveFilter(f);
          setIsCreating(false);
          setEditing(false);
        }}
        onOpenGenerator={() => setGenOpen(true)}
        onOpenSettings={() => setSettingsOpen(true)}
        onLock={handleLock}
      />

      <EntryList
        entries={filteredEntries}
        selectedId={isCreating ? null : selectedId}
        search={search}
        searchInputRef={searchInputRef}
        onSearchChange={setSearch}
        onSelect={(id) => {
          setSelectedId(id);
          setEditing(false);
          setIsCreating(false);
        }}
        onNewEntry={() => {
          setIsCreating(true);
          setEditing(false);
        }}
        onQuickCopyPassword={(id) => handleCopyField(id, "password")}
      />

      <EntryDetail
        entry={selectedEntry}
        editing={editing}
        isCreating={isCreating}
        pendingGeneratedPassword={pendingGenPw}
        onClearPendingGenerated={() => setPendingGenPw(null)}
        onStartEdit={() => setEditing(true)}
        onCancelEdit={() => {
          setEditing(false);
          setIsCreating(false);
        }}
        onSave={handleSaveEntry}
        onDelete={handleDeleteEntry}
        onToggleFavorite={handleToggleFavorite}
        onCopyField={handleCopyField}
        onCopyRaw={handleCopyRaw}
        onOpenGeneratorForInput={() => setGenOpen(true)}
      />

      <GeneratorModal
        open={genOpen}
        canApplyToEntry={editing || isCreating}
        onClose={() => setGenOpen(false)}
        onApply={(val) => setPendingGenPw(val)}
        onCopySecret={handleCopyRaw}
      />

      <SecurityModal
        open={settingsOpen}
        overview={overview}
        onClose={() => setSettingsOpen(false)}
        onOverviewUpdated={(ov) => setOverview(ov)}
      />

      <ClipboardToast
        secondsLeft={clipSeconds}
        label={clipLabel}
        onClearNow={handleClearClipboard}
      />
    </div>
  );
}
