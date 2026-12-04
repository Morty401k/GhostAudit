//! Configurazione persistente accanto all'eseguibile.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const PORTE_COMUNI: &str = "21,22,23,80,139,443,445,3389,8080";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_true")]
    pub dark_theme: bool,
    #[serde(default = "default_rete")]
    pub rete: String,
    #[serde(default = "default_porte")]
    pub porte: String,
    #[serde(default = "default_nmap")]
    pub nmap_options: String,
    #[serde(default = "default_modalita")]
    pub modalita_scan: String,
    #[serde(default = "default_true")]
    pub auto_start: bool,
    #[serde(default)]
    pub autorizzato: bool,
    #[serde(default)]
    pub porte_extra: Vec<u16>,
    #[serde(default = "default_pausa")]
    pub pausa_scenari: f64,
    #[serde(default)]
    pub telegram_token: String,
    #[serde(default)]
    pub telegram_chat_id: String,
}

fn default_language() -> String {
    "EN".to_string()
}
fn default_rete() -> String {
    String::new()
}
fn default_porte() -> String {
    PORTE_COMUNI.to_string()
}
fn default_nmap() -> String {
    "-sV -O -T4".to_string()
}
fn default_modalita() -> String {
    "vecchia".to_string()
}
fn default_true() -> bool {
    true
}
fn default_pausa() -> f64 {
    2.0
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: default_language(),
            dark_theme: default_true(),
            rete: default_rete(),
            porte: default_porte(),
            nmap_options: default_nmap(),
            modalita_scan: default_modalita(),
            auto_start: true,
            autorizzato: false,
            porte_extra: Vec::new(),
            pausa_scenari: default_pausa(),
            telegram_token: String::new(),
            telegram_chat_id: String::new(),
        }
    }
}

impl Config {
    /// Carica config.json; in caso di errore restituisce i default.
    pub fn load(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(testo) => {
                // PowerShell "UTF8" su Windows scrive un BOM: serde_json
                // non lo accetta e ricadrebbe sui default (rete automatica).
                let testo = testo.strip_prefix('\u{feff}').unwrap_or(&testo);
                serde_json::from_str(testo).unwrap_or_default()
            }
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let testo = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        fs::write(path, testo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_config_defaults_to_english() {
        let config: Config = serde_json::from_str(r#"{"rete":"192.168.1.0/24"}"#).unwrap();
        assert_eq!(config.language, "EN");
        assert!(config.dark_theme);
    }

    #[test]
    fn config_can_select_light_theme() {
        let config: Config = serde_json::from_str(r#"{"dark_theme":false}"#).unwrap();
        assert!(!config.dark_theme);
    }
}
