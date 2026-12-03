import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  EntrySecret,
  EntrySummary,
  GeneratedSecret,
  GeneratorOptions,
  KdfTier,
  PasswordStrength,
  UpsertEntryInput,
  VaultOverview,
  VaultProbeInfo,
} from "../types/vault";

export const api = {
  probeVault: (path?: string | null) =>
    invoke<VaultProbeInfo>("probe_vault", { path: path || null }),

  createKeyfile: (path: string) =>
    invoke<string>("create_keyfile", { path }),

  createVault: (params: {
    vaultName: string;
    masterPassword: string;
    kdfTier: KdfTier;
    vaultPath?: string | null;
    keyfilePath?: string | null;
  }) =>
    invoke<VaultOverview>("create_vault", {
      vaultName: params.vaultName,
      masterPassword: params.masterPassword,
      kdfTier: params.kdfTier,
      vaultPath: params.vaultPath || null,
      keyfilePath: params.keyfilePath || null,
    }),

  unlockVault: (params: {
    masterPassword: string;
    vaultPath?: string | null;
    keyfilePath?: string | null;
  }) =>
    invoke<VaultOverview>("unlock_vault", {
      masterPassword: params.masterPassword,
      vaultPath: params.vaultPath || null,
      keyfilePath: params.keyfilePath || null,
    }),

  lockVault: () => invoke<void>("lock_vault"),

  getOverview: () => invoke<VaultOverview>("get_overview"),

  listEntries: () => invoke<EntrySummary[]>("list_entries"),

  getEntrySecret: (id: string) => invoke<EntrySecret>("get_entry_secret", { id }),

  upsertEntry: (input: UpsertEntryInput) =>
    invoke<string>("upsert_entry", { input }),

  toggleFavorite: (id: string) => invoke<boolean>("toggle_favorite", { id }),

  deleteEntry: (id: string) => invoke<void>("delete_entry", { id }),

  copyEntryField: (id: string, field: "password" | "username" | "url") =>
    invoke<number>("copy_entry_field", { id, field }),

  copyRawSecret: (value: string) => invoke<number>("copy_raw_secret", { value }),

  clearClipboardNow: () => invoke<void>("clear_clipboard_now"),

  generatePassword: (options: GeneratorOptions) =>
    invoke<GeneratedSecret>("generate_password_cmd", { options }),

  checkPasswordStrength: (password: string) =>
    invoke<PasswordStrength>("check_password_strength", { password }),

  updateSecuritySettings: (autoLockMinutes: number, clipboardClearSecs: number) =>
    invoke<VaultOverview>("update_security_settings", {
      autoLockMinutes,
      clipboardClearSecs,
    }),

  changeMasterPassword: (params: {
    newPassword: string;
    newKdfTier: KdfTier;
    newKeyfilePath?: string | null;
  }) =>
    invoke<VaultOverview>("change_master_password", {
      newPassword: params.newPassword,
      newKdfTier: params.newKdfTier,
      newKeyfilePath: params.newKeyfilePath || null,
    }),

  exportEncryptedBackup: (destinationPath: string) =>
    invoke<string>("export_encrypted_backup", { destinationPath }),

  pickVaultFile: async (): Promise<string | null> => {
    const res = await open({
      title: "选择 AegisVault 保险库文件 (.aegis)",
      multiple: false,
      filters: [{ name: "AegisVault 保险库", extensions: ["aegis"] }],
    });
    return typeof res === "string" ? res : null;
  },

  pickKeyfile: async (): Promise<string | null> => {
    const res = await open({
      title: "选择物理密钥文件 (Keyfile)",
      multiple: false,
      filters: [{ name: "Keyfile", extensions: ["key", "aegiskey", "txt", "*"] }],
    });
    return typeof res === "string" ? res : null;
  },

  pickSaveKeyfile: async (): Promise<string | null> => {
    const res = await save({
      title: "保存新建的 512-bit 物理 Keyfile（请离线妥善保管）",
      defaultPath: "aegis-master.key",
      filters: [{ name: "Aegis Keyfile", extensions: ["key"] }],
    });
    return res ?? null;
  },

  pickSaveBackup: async (defaultName: string): Promise<string | null> => {
    const res = await save({
      title: "导出加密保险库备份 (.aegis)",
      defaultPath: defaultName,
      filters: [{ name: "AegisVault 加密备份", extensions: ["aegis"] }],
    });
    return res ?? null;
  },
};
