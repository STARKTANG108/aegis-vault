use arboard::Clipboard;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use zeroize::Zeroizing;

/// Smart OS Clipboard Guard:
/// Tracks the BLAKE3 hash of the secret placed into the clipboard and clears the OS clipboard
/// after `clear_after_secs` ONLY IF the clipboard still contains that exact secret
/// (prevents wiping unrelated text the user copied later).
pub struct ClipboardGuard {
    last_secret_hash: Arc<Mutex<Option<[u8; 32]>>>,
    generation: Arc<AtomicU64>,
}

impl Default for ClipboardGuard {
    fn default() -> Self {
        Self {
            last_secret_hash: Arc::new(Mutex::new(None)),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl ClipboardGuard {
    pub fn copy_secret(&self, secret: &str, clear_after_secs: u32) -> Result<(), String> {
        let mut cb = Clipboard::new().map_err(|e| format!("无法访问系统剪贴板: {e}"))?;
        cb.set_text(secret.to_string())
            .map_err(|e| format!("写入剪贴板失败: {e}"))?;

        let digest = *blake3::hash(secret.as_bytes()).as_bytes();
        {
            let mut guard = self.last_secret_hash.lock().unwrap();
            *guard = Some(digest);
        }

        let my_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let hash_ref = Arc::clone(&self.last_secret_hash);
        let gen_ref = Arc::clone(&self.generation);
        let secs = clear_after_secs.clamp(5, 120) as u64;

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            if gen_ref.load(Ordering::SeqCst) != my_gen {
                return;
            }
            clear_if_matching(&hash_ref);
        });

        Ok(())
    }

    pub fn clear_now(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        clear_if_matching(&self.last_secret_hash);
    }
}

fn clear_if_matching(hash_ref: &Arc<Mutex<Option<[u8; 32]>>>) {
    let expected = {
        let mut guard = hash_ref.lock().unwrap();
        guard.take()
    };
    let Some(expected_hash) = expected else {
        return;
    };

    if let Ok(mut cb) = Clipboard::new() {
        if let Ok(current) = cb.get_text() {
            let current_z = Zeroizing::new(current);
            let cur_hash = *blake3::hash(current_z.as_bytes()).as_bytes();
            if subtle::ConstantTimeEq::ct_eq(&cur_hash[..], &expected_hash[..]).into() {
                let _ = cb.set_text(String::new());
            }
        }
    }
}
