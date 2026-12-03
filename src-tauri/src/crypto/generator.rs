use rand::distributions::{Distribution, Uniform};
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWER_CLEAN: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_CLEAN: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_CLEAN: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:;,.?";
const SYMBOLS_CLEAN: &[u8] = b"!@#$%^&*-_=+?";

// Curated 256-word high-readability Diceware wordlist (exactly 8 bits of entropy per word!)
const WORDLIST: &[&str; 256] = &[
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apex",
    "apron", "arbor", "arrow", "aspen", "atlas", "atoll", "aurora", "autumn",
    "badge", "balsa", "banjo", "baron", "basalt", "basin", "beacon", "beech",
    "berry", "beryl", "bison", "blade", "blaze", "bloom", "bluff", "boulder",
    "brass", "breeze", "briar", "bridge", "brine", "brook", "brush", "cabin",
    "cairn", "camel", "canal", "canoe", "canyon", "caper", "carob", "carve",
    "cedar", "chalk", "charm", "chasm", "chess", "chime", "cider", "cinder",
    "citrus", "clasp", "cliff", "cloak", "cloud", "clover", "cobalt", "cobra",
    "comet", "conch", "copper", "coral", "cornet", "crane", "creek", "crest",
    "crisp", "crown", "crust", "crystal", "cypress", "dagger", "daisy", "delta",
    "denim", "desert", "diode", "diver", "dolphin", "domino", "drake", "drift",
    "drizzle", "drum", "dune", "dusk", "eagle", "earth", "ebony", "echo",
    "egret", "elder", "elm", "ember", "emerald", "enigma", "epoch", "equinox",
    "falcon", "fable", "fern", "ferry", "fiber", "field", "fig", "finch",
    "fjord", "flame", "flint", "flora", "flute", "focus", "forest", "forge",
    "fossil", "fox", "frost", "gale", "garnet", "gazelle", "gecko", "geyser",
    "ginger", "glacier", "glade", "gleam", "glider", "globe", "granite", "grove",
    "harbor", "harvest", "haven", "hawk", "hazel", "hearth", "heather", "helix",
    "heron", "hickory", "horizon", "husk", "ibex", "icicle", "indigo", "inlet",
    "iris", "iron", "island", "ivory", "jackal", "jade", "jaguar", "jasmine",
    "jasper", "juniper", "kayak", "kelp", "kestrel", "kettle", "kiln", "kite",
    "knoll", "koala", "lagoon", "larch", "lark", "laser", "laurel", "lava",
    "ledger", "lemon", "lemur", "lens", "leopard", "lichen", "lilac", "linden",
    "linen", "lizard", "lotus", "lunar", "lynx", "magnet", "magpie", "mango",
    "mantle", "maple", "marble", "marrow", "marsh", "marten", "matrix", "meadow",
    "melon", "mercury", "mesa", "meteor", "mica", "millet", "mint", "mirage",
    "monarch", "monsoon", "moose", "mortar", "mosaic", "moss", "mulberry", "nebula",
    "nectar", "needle", "nettle", "nickel", "nimbus", "nomad", "north", "nutmeg",
    "oasis", "obsidian", "ocelot", "ochre", "olive", "omega", "onyx", "opal",
    "orbit", "orchid", "oriole", "osprey", "otter", "owl", "oyster", "paladin",
    "palace", "palm", "panda", "panther", "papaya", "parch", "pebble", "pelican",
    "penguin", "pepper", "petal", "phoenix", "pillar", "pine", "planet", "quartz",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GeneratorOptions {
    Random {
        length: usize,
        uppercase: bool,
        lowercase: bool,
        digits: bool,
        symbols: bool,
        exclude_ambiguous: bool,
    },
    Passphrase {
        word_count: usize,
        separator: String,
        capitalize: bool,
        include_number: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
    pub strength_score: u8,
    pub strength_label: String,
    pub crack_time_estimate: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasswordStrength {
    pub score: u8,
    pub label: String,
    pub entropy_bits: f64,
    pub crack_time_estimate: String,
}

pub fn generate_secret(opts: GeneratorOptions) -> GeneratedSecret {
    match opts {
        GeneratorOptions::Random {
            length,
            uppercase,
            lowercase,
            digits,
            symbols,
            exclude_ambiguous,
        } => {
            let len = length.clamp(8, 128);
            let mut pools: Vec<&[u8]> = Vec::new();
            if lowercase {
                pools.push(if exclude_ambiguous { LOWER_CLEAN } else { LOWER });
            }
            if uppercase {
                pools.push(if exclude_ambiguous { UPPER_CLEAN } else { UPPER });
            }
            if digits {
                pools.push(if exclude_ambiguous { DIGITS_CLEAN } else { DIGITS });
            }
            if symbols {
                pools.push(if exclude_ambiguous { SYMBOLS_CLEAN } else { SYMBOLS });
            }
            if pools.is_empty() {
                pools.push(LOWER_CLEAN);
                pools.push(DIGITS_CLEAN);
            }

            let mut combined: Vec<u8> = Vec::new();
            for p in &pools {
                combined.extend_from_slice(p);
            }

            let mut rng = OsRng;
            let mut chars: Vec<u8> = Vec::with_capacity(len);
            // Guarantee at least one character from each enabled pool
            for p in &pools {
                if chars.len() < len {
                    let idx = Uniform::from(0..p.len()).sample(&mut rng);
                    chars.push(p[idx]);
                }
            }
            let dist = Uniform::from(0..combined.len());
            while chars.len() < len {
                chars.push(combined[dist.sample(&mut rng)]);
            }
            // Cryptographically unbiased Fisher-Yates shuffle via OsRng
            chars.shuffle(&mut rng);

            let value = String::from_utf8(chars).expect("ASCII charset");
            let entropy = (len as f64) * (combined.len() as f64).log2();
            let analysis = analyze_with_entropy(&value, entropy);
            GeneratedSecret {
                value,
                entropy_bits: (entropy * 10.0).round() / 10.0,
                strength_score: analysis.score,
                strength_label: analysis.label,
                crack_time_estimate: analysis.crack_time_estimate,
            }
        }
        GeneratorOptions::Passphrase {
            word_count,
            separator,
            capitalize,
            include_number,
        } => {
            let count = word_count.clamp(4, 10);
            let sep = if separator.is_empty() { "-" } else { separator.as_str() };
            let mut rng = OsRng;
            let word_dist = Uniform::from(0..WORDLIST.len());
            let mut parts: Vec<String> = Vec::with_capacity(count);
            for _ in 0..count {
                let w = WORDLIST[word_dist.sample(&mut rng)];
                if capitalize {
                    let mut chs = w.chars();
                    if let Some(first) = chs.next() {
                        parts.push(format!("{}{}", first.to_uppercase(), chs.as_str()));
                    }
                } else {
                    parts.push(w.to_string());
                }
            }
            let mut entropy = (count as f64) * (WORDLIST.len() as f64).log2();
            if include_number {
                let num = Uniform::from(10u32..100u32).sample(&mut rng);
                let idx = Uniform::from(0..count).sample(&mut rng);
                parts[idx].push_str(&num.to_string());
                entropy += (90.0_f64 * count as f64).log2();
            }
            let value = parts.join(sep);
            let analysis = analyze_with_entropy(&value, entropy);
            GeneratedSecret {
                value,
                entropy_bits: (entropy * 10.0).round() / 10.0,
                strength_score: analysis.score,
                strength_label: analysis.label,
                crack_time_estimate: analysis.crack_time_estimate,
            }
        }
    }
}

pub fn analyze_password(pw: &str) -> PasswordStrength {
    if pw.is_empty() {
        return PasswordStrength {
            score: 0,
            label: "空密码".to_string(),
            entropy_bits: 0.0,
            crack_time_estimate: "瞬间破解".to_string(),
        };
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_sym = false;
    let mut has_unicode = false;
    for ch in pw.chars() {
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii_punctuation() || ch == ' ' {
            has_sym = true;
        } else {
            has_unicode = true;
        }
    }
    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_sym {
        pool += 32;
    }
    if has_unicode {
        pool += 64;
    }
    let pool = pool.max(10);

    // Penalize excessive repeated characters
    let unique_chars: std::collections::HashSet<char> = pw.chars().collect();
    let len = pw.chars().count();
    let diversity = (unique_chars.len() as f64 / len.max(1) as f64).clamp(0.35, 1.0);
    let mut entropy = (len as f64) * (pool as f64).log2() * diversity;

    let lower = pw.to_lowercase();
    for weak in ["123456", "password", "qwerty", "admin", "111111", "000000", "abc123"] {
        if lower.contains(weak) {
            entropy *= 0.45;
            break;
        }
    }

    analyze_with_entropy(pw, entropy)
}

fn analyze_with_entropy(_pw: &str, entropy: f64) -> PasswordStrength {
    let score = ((entropy / 110.0) * 100.0).clamp(5.0, 100.0).round() as u8;
    let label = if entropy < 38.0 {
        "极弱"
    } else if entropy < 56.0 {
        "较弱"
    } else if entropy < 75.0 {
        "中等"
    } else if entropy < 100.0 {
        "强"
    } else {
        "军工级极强"
    }
    .to_string();

    // Estimate offline crack time assuming Argon2id-protected attack budget (~10^4 guesses/sec across GPU cluster)
    let crack_time_estimate = if entropy < 28.0 {
        "数分钟内"
    } else if entropy < 42.0 {
        "数天至数周"
    } else if entropy < 56.0 {
        "数百年"
    } else if entropy < 72.0 {
        "数百万年"
    } else if entropy < 95.0 {
        "数十亿年以上"
    } else {
        "超过宇宙年龄（不可暴力破解）"
    }
    .to_string();

    PasswordStrength {
        score,
        label,
        entropy_bits: (entropy * 10.0).round() / 10.0,
        crack_time_estimate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_password_respects_all_pools_and_length() {
        let gen = generate_secret(GeneratorOptions::Random {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        });
        assert_eq!(gen.value.len(), 24);
        assert!(gen.value.chars().any(|c| c.is_ascii_uppercase()));
        assert!(gen.value.chars().any(|c| c.is_ascii_lowercase()));
        assert!(gen.value.chars().any(|c| c.is_ascii_digit()));
        assert!(!gen.value.contains('0') && !gen.value.contains('O') && !gen.value.contains('l'));
        assert!(gen.entropy_bits > 130.0);
    }

    #[test]
    fn passphrase_has_high_entropy() {
        let gen = generate_secret(GeneratorOptions::Passphrase {
            word_count: 6,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        });
        assert_eq!(gen.value.split('-').count(), 6);
        assert!(gen.entropy_bits >= 56.0);
    }
}
