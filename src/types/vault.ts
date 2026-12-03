export type Category = "login" | "finance" | "dev_key" | "social" | "note" | "other";

export type KdfTier = "standard" | "high" | "paranoid";

export interface VaultProbeInfo {
  exists: boolean;
  path: string;
  uses_keyfile: boolean;
  kdf_summary: string;
  file_size_bytes: number;
}

export interface VaultOverview {
  vault_name: string;
  vault_path: string;
  file_size_bytes: number;
  kdf_summary: string;
  kdf_tier_label: string;
  cipher_summary: string;
  uses_keyfile: boolean;
  auto_lock_minutes: number;
  clipboard_clear_secs: number;
  total_entries: number;
  weak_count: number;
  reused_count: number;
  strong_count: number;
  avg_entropy_bits: number;
}

export interface EntrySummary {
  id: string;
  title: string;
  username: string;
  url: string;
  category: Category;
  tags: string[];
  favorite: boolean;
  created_at: number;
  updated_at: number;
  password_len: number;
  strength_score: number;
  strength_label: string;
  entropy_bits: number;
  is_reused: boolean;
  has_notes: boolean;
}

export interface PasswordHistoryItem {
  password: string;
  changed_at: number;
}

export interface EntrySecret {
  id: string;
  password: string;
  notes: string;
  password_history: PasswordHistoryItem[];
}

export interface UpsertEntryInput {
  id?: string | null;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  category: Category;
  tags: string[];
  favorite: boolean;
}

export type GeneratorOptions =
  | {
      mode: "random";
      length: number;
      uppercase: boolean;
      lowercase: boolean;
      digits: boolean;
      symbols: boolean;
      exclude_ambiguous: boolean;
    }
  | {
      mode: "passphrase";
      word_count: number;
      separator: string;
      capitalize: boolean;
      include_number: boolean;
    };

export interface GeneratedSecret {
  value: string;
  entropy_bits: number;
  strength_score: number;
  strength_label: string;
  crack_time_estimate: string;
}

export interface PasswordStrength {
  score: number;
  label: string;
  entropy_bits: number;
  crack_time_estimate: string;
}

export const CATEGORY_META: Record<Category, { label: string; color: string }> = {
  login: { label: "网站登录", color: "#E7C578" },
  finance: { label: "银行金融", color: "#5FD4A2" },
  dev_key: { label: "开发密钥 / API", color: "#7AA8FF" },
  social: { label: "社交账号", color: "#E88BB8" },
  note: { label: "安全笔记", color: "#B89BFF" },
  other: { label: "其他凭据", color: "#9BA3B8" },
};
