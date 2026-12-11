// tests/env_templates.rs
//
// The two env templates are what a deployer copies. Every setting the server
// reads must appear in both (set, or commented out as `# NAME=`), so a new
// setting cannot ship without being documented where people look.
//
// Found 2026-12-11: .env.prod.example had drifted from config.rs (no
// AUDIT_HASH_KEY, TRUST_PROXY_HEADER or Paddle block), and .env.example held
// `YOUR_VALUE_HERE` lines from a sync run, with numeric defaults replaced by
// placeholders. No database needed.

use std::collections::BTreeSet;

const CONFIG: &str = include_str!("../src/config.rs");
const DEV: &str = include_str!("../.env.example");
const PROD: &str = include_str!("../.env.prod.example");

/// Settings that exist for development only and need no production entry.
const DEV_ONLY: &[&str] = &["STORAGE_LOCAL_PATH"];

/// Every literal setting name config.rs reads: `require!("X")`,
/// `optional!("X", …)`, `env::var("X")` and the Paddle `price("X", …)`.
/// The QUOTA_<PLAN>_<WHAT> names are built with `concat!` and documented as a
/// family in .env.example.
fn names_read_by_config() -> BTreeSet<String> {
    let re = regex::Regex::new(r#"(?:require!|optional!|env::var|price)\(\s*"([A-Z][A-Z0-9_]+)""#)
        .unwrap();
    re.captures_iter(CONFIG).map(|c| c[1].to_string()).collect()
}

/// Names in a template, set or commented out once (`NAME=` or `# NAME=`).
fn names_in(template: &str) -> BTreeSet<String> {
    template
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let l = l.strip_prefix('#').map(str::trim_start).unwrap_or(l);
            let (name, _) = l.split_once('=')?;
            let ok = !name.is_empty()
                && name.starts_with(|c: char| c.is_ascii_uppercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            ok.then(|| name.to_string())
        })
        .collect()
}

#[test]
fn config_reads_a_known_set_of_names() {
    // Guards the scanner itself: if it stopped matching, every test below
    // would pass vacuously.
    let names = names_read_by_config();
    for n in [
        "DATABASE_URL",
        "JWT_SECRET",
        "AUDIT_HASH_KEY",
        "PADDLE_PRICE_TEAM_MONTHLY",
    ] {
        assert!(names.contains(n), "scanner missed {n}: {names:?}");
    }
}

#[test]
fn every_setting_is_in_the_development_template() {
    let have = names_in(DEV);
    let missing: Vec<_> = names_read_by_config()
        .into_iter()
        .filter(|n| !have.contains(n))
        .collect();
    assert!(missing.is_empty(), ".env.example lacks {missing:?}");
}

#[test]
fn every_setting_is_in_the_production_template() {
    let have = names_in(PROD);
    let missing: Vec<_> = names_read_by_config()
        .into_iter()
        .filter(|n| !have.contains(n) && !DEV_ONLY.contains(&n.as_str()))
        .collect();
    assert!(missing.is_empty(), ".env.prod.example lacks {missing:?}");
}

#[test]
fn templates_hold_real_defaults_not_placeholders() {
    for (file, text) in [(".env.example", DEV), (".env.prod.example", PROD)] {
        for (i, line) in text.lines().enumerate() {
            assert!(
                !line.contains("YOUR_VALUE_HERE")
                    && !line.contains("YOUR_KEY_HERE")
                    && !line.contains("YOUR_PASSWORD_HERE"),
                "{file}:{}: placeholder instead of a default or an empty value: {line}",
                i + 1
            );
        }
    }
}

#[test]
fn no_setting_is_set_twice() {
    for (file, text) in [(".env.example", DEV), (".env.prod.example", PROD)] {
        let mut seen = BTreeSet::new();
        for line in text.lines().map(str::trim) {
            if line.starts_with('#') {
                continue;
            }
            if let Some((name, _)) = line.split_once('=') {
                assert!(seen.insert(name.to_string()), "{file}: {name} is set twice");
            }
        }
    }
}
