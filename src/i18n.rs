use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

const SOURCES: &[(&str, &str)] = &[
    ("fr", include_str!("../lang/fr.json")),
    ("en", include_str!("../lang/en.json")),
    ("es", include_str!("../lang/es.json")),
    ("de", include_str!("../lang/de.json")),
    ("it", include_str!("../lang/it.json")),
];

struct Lang {
    code: &'static str,
    name: String,
    texts: HashMap<String, String>,
}

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static LANGS: OnceLock<Vec<Lang>> = OnceLock::new();

fn langs() -> &'static [Lang] {
    LANGS.get_or_init(|| {
        SOURCES
            .iter()
            .map(|(code, raw)| {
                let mut texts: HashMap<String, String> =
                    serde_json::from_str(raw).expect("fichier de langue invalide");
                let name = texts.remove("_name").unwrap_or_else(|| code.to_string());
                Lang { code, name, texts }
            })
            .collect()
    })
}

pub fn available() -> Vec<(&'static str, String)> {
    langs().iter().map(|l| (l.code, l.name.clone())).collect()
}

pub fn set(lang: &str) {
    let i = langs().iter().position(|l| l.code == lang).unwrap_or(0);
    CURRENT.store(i, Ordering::Relaxed);
}

pub fn default_lang() -> String {
    #[cfg(windows)]
    let primary =
        (unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() } & 0x3ff) as u32;
    #[cfg(not(windows))]
    let primary = match std::env::var("LANG").unwrap_or_default().get(..2) {
        Some("fr") => 0x0c,
        Some("es") => 0x0a,
        Some("de") => 0x07,
        Some("it") => 0x10,
        _ => 0x09,
    };
    match primary {
        0x0c => "fr",
        0x0a => "es",
        0x07 => "de",
        0x10 => "it",
        _ => "en",
    }
    .into()
}

pub fn trn(key: &str) -> String {
    let langs = langs();
    langs[CURRENT.load(Ordering::Relaxed)]
        .texts
        .get(key)
        .or_else(|| langs[0].texts.get(key))
        .cloned()
        .unwrap_or_else(|| key.to_string())
}

pub fn fmt(key: &str, args: &[String]) -> String {
    let template = trn(key);
    let mut out = String::new();
    let mut it = args.iter();
    let mut rest = template.as_str();
    while let Some(i) = rest.find("{}") {
        out.push_str(&rest[..i]);
        out.push_str(it.next().map(String::as_str).unwrap_or(""));
        rest = &rest[i + 2..];
    }
    out.push_str(rest);
    out
}

#[macro_export]
macro_rules! tr {
    ($k:literal) => {
        $crate::i18n::trn($k)
    };
    ($k:literal, $($a:expr),+ $(,)?) => {
        $crate::i18n::fmt($k, &[$($a.to_string()),+])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders() {
        assert_eq!(fmt("{}", &["x".into()]), "x");
    }

    #[test]
    fn every_language_matches_the_reference() {
        let all = langs();
        for l in &all[1..] {
            for (k, reference) in &all[0].texts {
                let t = l
                    .texts
                    .get(k)
                    .unwrap_or_else(|| panic!("{} manque dans {}", k, l.code));
                assert_eq!(
                    reference.matches("{}").count(),
                    t.matches("{}").count(),
                    "{} / {}",
                    l.code,
                    k
                );
            }
            for k in l.texts.keys() {
                assert!(
                    all[0].texts.contains_key(k),
                    "{} en trop dans {}",
                    k,
                    l.code
                );
            }
        }
    }

    #[test]
    fn keys_used_in_code_exist() {
        let re = regex::Regex::new(r#"(?:tr!|msg!|trn|fmt|Text::new)\(\s*"([a-z0-9_]+)""#).unwrap();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            for c in re.captures_iter(&text) {
                assert!(
                    langs()[0].texts.contains_key(&c[1]),
                    "clé absente de fr.json : {} ({})",
                    &c[1],
                    path.display()
                );
            }
        }
    }
}
