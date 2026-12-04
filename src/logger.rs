//! Persistent logger: logs/audit_<session>.log + audit_<session>.json

use chrono::Local;
use crate::localization::Language;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventoLog {
    pub timestamp: String,
    pub livello: String,
    pub modulo: String,
    pub azione: String,
    pub dettagli: String,
}

pub type LogSink = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub struct Logger {
    pub nome_sessione: String,
    pub percorso_log: PathBuf,
    pub percorso_json: PathBuf,
    eventi: Mutex<Vec<EventoLog>>,
    sink: Option<LogSink>,
    language: Language,
}

const DIMENSIONE_MAX: u64 = 5 * 1024 * 1024;

impl Logger {
    pub fn new(
        cartella: &Path,
        nome_sessione: &str,
        sink: Option<LogSink>,
        language: Language,
    ) -> std::io::Result<Self> {
        fs::create_dir_all(cartella)?;
        let percorso_log = cartella.join(format!("audit_{}.log", nome_sessione));
        let percorso_json = cartella.join(format!("audit_{}.json", nome_sessione));
        let logger = Self {
            nome_sessione: nome_sessione.to_string(),
            percorso_log,
            percorso_json,
            eventi: Mutex::new(Vec::new()),
            sink,
            language,
        };
        logger.scrivi_intestazione();
        Ok(logger)
    }

    fn scrivi_intestazione(&self) {
        let titolo = self.language.text(
            "GhostAudit Rust - Session:",
            "GhostAudit Rust - Sessione:",
        );
        let avvio = self.language.text("Started:", "Avvio:");
        let testo = format!(
            "{}\n  {} {}\n  {} {}\n{}\n\n",
            "=".repeat(60),
            titolo,
            self.nome_sessione,
            avvio,
            Local::now().format("%d/%m/%Y %H:%M:%S"),
            "=".repeat(60)
        );
        let _ = fs::write(&self.percorso_log, testo);
    }

    fn controlla_dimensione(&self) {
        if let Ok(meta) = fs::metadata(&self.percorso_log) {
            if meta.len() > DIMENSIONE_MAX {
                let vecchio = PathBuf::from(
                    self.percorso_log
                        .to_string_lossy()
                        .replace(".log", "_old.log"),
                );
                let _ = fs::rename(&self.percorso_log, vecchio);
                self.scrivi_intestazione();
            }
        }
    }

    pub fn log(&self, livello: &str, modulo: &str, azione: &str, dettagli: &str) {
        let timestamp = Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
        let mut riga = format!(
            "[{}] [{:6}] [{:16}] {}",
            timestamp, livello, modulo, azione
        );
        if !dettagli.is_empty() {
            riga.push_str(" | ");
            riga.push_str(dettagli);
        }
        riga.push('\n');

        self.controlla_dimensione();
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.percorso_log)
        {
            let _ = f.write_all(riga.as_bytes());
        }

        if let Ok(mut eventi) = self.eventi.lock() {
            eventi.push(EventoLog {
                timestamp,
                livello: livello.to_string(),
                modulo: modulo.to_string(),
                azione: azione.to_string(),
                dettagli: dettagli.to_string(),
            });
        }

        if let Some(sink) = &self.sink {
            sink(livello, riga.trim_end());
        }
    }

    pub fn info(&self, modulo: &str, azione: &str, dettagli: &str) {
        self.log("INFO", modulo, azione, dettagli);
    }
    pub fn warn(&self, modulo: &str, azione: &str, dettagli: &str) {
        self.log("WARN", modulo, azione, dettagli);
    }
    pub fn alert(&self, modulo: &str, azione: &str, dettagli: &str) {
        self.log("ALERT", modulo, azione, dettagli);
    }
    pub fn errore(&self, modulo: &str, azione: &str, dettagli: &str) {
        self.log("ERROR", modulo, azione, dettagli);
    }

    /// Writes accumulated events to the JSON file, appending to existing events.
    pub fn flush_json(&self) {
        let mut eventi = match self.eventi.lock() {
            Ok(mut e) => std::mem::take(&mut *e),
            Err(_) => return,
        };
        if eventi.is_empty() {
            return;
        }
        let mut esistenti: Vec<EventoLog> = Vec::new();
        if let Ok(testo) = fs::read_to_string(&self.percorso_json) {
            if let Ok(v) = serde_json::from_str::<Vec<EventoLog>>(&testo) {
                esistenti = v;
            }
        }
        esistenti.append(&mut eventi);
        if let Ok(testo) = serde_json::to_string_pretty(&esistenti) {
            let _ = fs::write(&self.percorso_json, testo);
        }
    }

    pub fn chiudi(&self) {
        self.flush_json();
        let sessione_terminata = self.language.text("Session ended:", "Sessione terminata:");
        let chiusura = format!(
            "\n{}\n  {} {}\n{}\n",
            "=".repeat(60),
            sessione_terminata,
            Local::now().format("%d/%m/%Y %H:%M:%S"),
            "=".repeat(60)
        );
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.percorso_log)
        {
            let _ = f.write_all(chiusura.as_bytes());
        }
    }
}
