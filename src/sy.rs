//! Sy `Sy其他配置.py` key/value configuration parser.

use serde::Serialize;
use std::fs;

pub const DEFAULT_SY_CONFIG: &str = "/storage/emulated/0/Sy美化/Sy其他配置.py";
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyConfigEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
}

/// Parse `key=value` lines, stripping `#` comments and surrounding whitespace.
pub fn parse_sy_config(text: &str) -> Result<Vec<SyConfigEntry>, String> {
    let mut entries = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("missing '=' at line {line_no}: {line}"));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(format!("empty key at line {line_no}"));
        }
        entries.push(SyConfigEntry {
            key: key.to_string(),
            value: value.to_string(),
            line: line_no,
        });
    }
    Ok(entries)
}

pub fn load_sy_config(path: &str) -> Result<Vec<SyConfigEntry>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("failed to stat config {path}: {e}"))?;
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(format!(
            "config file too large ({} bytes, max {MAX_CONFIG_BYTES})",
            meta.len()
        ));
    }
    let text =
        fs::read_to_string(path).map_err(|e| format!("failed to read config {path}: {e}"))?;
    parse_sy_config(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keys_comments_and_empty_values() {
        let text = "# comment\n只开启皮肤功能=1 # inline\n自定义全局昵称=\n主页称号英雄 = 1005\n";
        let entries = parse_sy_config(text).unwrap();
        assert_eq!(
            entries,
            vec![
                SyConfigEntry {
                    key: "只开启皮肤功能".into(),
                    value: "1".into(),
                    line: 2
                },
                SyConfigEntry {
                    key: "自定义全局昵称".into(),
                    value: "".into(),
                    line: 3
                },
                SyConfigEntry {
                    key: "主页称号英雄".into(),
                    value: "1005".into(),
                    line: 4
                },
            ]
        );
    }

    #[test]
    fn rejects_missing_equals_and_empty_key() {
        assert!(parse_sy_config("只开启皮肤功能 1\n").is_err());
        assert!(parse_sy_config("=1\n").is_err());
    }
}
