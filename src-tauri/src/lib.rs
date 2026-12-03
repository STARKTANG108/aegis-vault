mod clipboard;
mod commands;
mod crypto;
mod models;

use commands::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            commands::probe_vault,
            commands::create_keyfile,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::get_overview,
            commands::list_entries,
            commands::get_entry_secret,
            commands::upsert_entry,
            commands::toggle_favorite,
            commands::delete_entry,
            commands::copy_entry_field,
            commands::copy_raw_secret,
            commands::clear_clipboard_now,
            commands::generate_password_cmd,
            commands::check_password_strength,
            commands::update_security_settings,
            commands::change_master_password,
            commands::export_encrypted_backup,
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                // Scrub clipboard & zeroize unlocked vault keys immediately on app exit
                let state = window.state::<AppState>();
                state.clipboard.clear_now();
                if let Ok(mut guard) = state.vault.lock() {
                    *guard = None;
                };
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running AegisVault");
}
