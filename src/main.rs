#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod hostname;
mod logger;
mod localization;
mod net;
mod nmap_options;
mod oui;
mod pdf;
mod report_engine;
mod scanner;
mod scenario_engine;

use chrono::Local;
use config::Config;
use logger::{LogSink, Logger};
use localization::{
    display_value, localize_note, localize_phase, scan_mode_label, scenario_label, Language,
};
use net::TargetNet;
use scanner::Device;
use scenario_engine::ScenarioResult;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::Color32;

// ─── Dark, high-contrast color palette ──────────────────────────────
#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    panel: Color32,
    panel2: Color32,
    border: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_secondary: Color32,
    accent_button: Color32,
    warning: Color32,
    alert: Color32,
    alert_button: Color32,
    error: Color32,
}

impl Palette {
    const fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(13, 17, 23),
            panel: Color32::from_rgb(22, 27, 34),
            panel2: Color32::from_rgb(30, 38, 49),
            border: Color32::from_rgb(57, 66, 78),
            text: Color32::from_rgb(235, 240, 246),
            muted: Color32::from_rgb(164, 174, 186),
            accent: Color32::from_rgb(117, 223, 191),
            accent_secondary: Color32::from_rgb(135, 190, 245),
            accent_button: Color32::from_rgb(35, 124, 99),
            warning: Color32::from_rgb(242, 204, 120),
            alert: Color32::from_rgb(255, 145, 145),
            alert_button: Color32::from_rgb(151, 66, 73),
            error: Color32::from_rgb(216, 173, 255),
        }
    }

    const fn light() -> Self {
        Self {
            bg: Color32::from_rgb(244, 247, 250),
            panel: Color32::from_rgb(255, 255, 255),
            panel2: Color32::from_rgb(236, 241, 246),
            border: Color32::from_rgb(205, 214, 223),
            text: Color32::from_rgb(36, 45, 56),
            muted: Color32::from_rgb(91, 103, 116),
            accent: Color32::from_rgb(33, 127, 99),
            accent_secondary: Color32::from_rgb(47, 104, 161),
            accent_button: Color32::from_rgb(35, 124, 99),
            warning: Color32::from_rgb(145, 94, 0),
            alert: Color32::from_rgb(172, 46, 52),
            alert_button: Color32::from_rgb(151, 66, 73),
            error: Color32::from_rgb(112, 74, 158),
        }
    }
}

fn scheda(palette: Palette) -> egui::Frame {
    egui::Frame::default()
        .fill(palette.panel)
        .stroke(egui::Stroke::new(1.0_f32, palette.border))
        .corner_radius(egui::CornerRadius::same(12))
        .inner_margin(egui::Margin::same(12))
}

// ─── Worker-to-GUI messages ─────────────────────────────────────────
enum UiMsg {
    Log {
        level: String,
        text: String,
    },
    Phase {
        phase: String,
        progress: u8,
    },
    Device(Device),
    Scenario(ScenarioResult),
    Done(DoneInfo),
}

struct DoneInfo {
    sessione: String,
    log_path: PathBuf,
    report: Option<PathBuf>,
    risultati: PathBuf,
    dispositivi: usize,
    scenari: usize,
    secondi: f64,
    interrotto: bool,
    errore: Option<String>,
}

// ─── Audit worker ───────────────────────────────────────────────────
fn scrivi_risultati(
    percorso: &Path,
    sessione: &str,
    rete: &str,
    modalita: &str,
    opzioni: &str,
    dispositivi: &[Device],
    scenari: &[ScenarioResult],
) {
    let rilevabili = scenari.iter().filter(|s| s.rilevabile).count();
    let valore = serde_json::json!({
        "sessione": sessione,
        "data": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        "rete": rete,
        "modalita": modalita,
        "nmap_options": opzioni,
        "statistiche": {
            "dispositivi": dispositivi.len(),
            "scenari": scenari.len(),
            "scenari_rilevabili": rilevabili,
            "scenari_non_rilevati": scenari.len().saturating_sub(rilevabili),
            "dispositivi_con_mac": dispositivi.iter().filter(|d| d.mac != "sconosciuto").count(),
            "dispositivi_con_hostname": dispositivi.iter().filter(|d| d.hostname != "sconosciuto").count(),
        },
        "dispositivi": dispositivi,
        "scenari": scenari,
    });
    if let Ok(testo) = serde_json::to_string_pretty(&valore) {
        let _ = std::fs::write(percorso, testo);
    }
}

fn esegui_audit(
    cfg: Config,
    sessione: String,
    base: PathBuf,
    tx: Sender<UiMsg>,
    stop: Arc<AtomicBool>,
    auto: bool,
) {
    let language = Language::from_code(&cfg.language);
    let cartella_log = base.join("logs");
    let cartella_report = base.join("reports");
    let _ = std::fs::create_dir_all(&cartella_log);
    let _ = std::fs::create_dir_all(&cartella_report);

    let tx_log = tx.clone();
    let sink: LogSink = Arc::new(move |livello: &str, riga: &str| {
        let _ = tx_log.send(UiMsg::Log {
            level: livello.to_string(),
            text: riga.to_string(),
        });
    });

    let logger = match Logger::new(&cartella_log, &sessione, Some(sink), language) {
        Ok(l) => l,
        Err(e) => {
            let _ = tx.send(UiMsg::Done(DoneInfo {
                sessione: sessione.clone(),
                log_path: cartella_log.join(format!("audit_{}.log", sessione)),
                report: None,
                risultati: cartella_log.join(format!("risultati_{}.json", sessione)),
                dispositivi: 0,
                scenari: 0,
                secondi: 0.0,
                interrotto: false,
                errore: Some(format!(
                    "{}: {}",
                    language.text("Could not create the logger", "Impossibile creare il registro"),
                    e
                )),
            }));
            return;
        }
    };

    logger.info(
        "ghostaudit",
        "session",
        &format!(
            "{} {} - GhostAudit Rust",
            language.text("Session", "Sessione"),
            sessione
        ),
    );
    logger.info(
        "ghostaudit",
        "configuration",
        &format!(
            "{}={} {}={} Nmap={} {}={}",
            language.text("network", "rete"),
            if cfg.rete.is_empty() {
                language.text("automatic", "automatica")
            } else {
                &cfg.rete
            },
            language.text("ports", "porte"),
            cfg.porte,
            cfg.nmap_options,
            language.text("mode", "modalità"),
            scan_mode_label(&cfg.modalita_scan, language)
        ),
    );
    if auto {
        logger.warn(
            "ghostaudit",
            "AUTO-START",
            language.text(
                "Authorization was enabled automatically (config auto_start=true). The scan starts without manual confirmation. Only scan networks you own or are authorized to assess.",
                "L'autorizzazione è stata attivata automaticamente (auto_start=true). La scansione parte senza conferma manuale. Verifica solo reti di tua proprietà o per cui hai ricevuto un'autorizzazione esplicita."
            ),
        );
    }

    let inizio = Instant::now();
    let tx_phase = tx.clone();
    let progress = move |fase: &str, pct: u8| {
        let _ = tx_phase.send(UiMsg::Phase {
            phase: fase.to_string(),
            progress: pct,
        });
    };

    let risultati_path = cartella_log.join(format!("risultati_{}.json", sessione));
    let mut report_path: Option<PathBuf> = None;
    let mut dispositivi: Vec<Device> = Vec::new();
    let mut scenari: Vec<ScenarioResult> = Vec::new();
    let mut rete_desc = cfg.rete.clone();
    let mut opzioni_desc = String::new();
    let mut errore: Option<String> = None;
    let mut interrotto = false;

    let esito = (|| -> Result<(), String> {
        if !cfg.autorizzato {
            return Err(
                language.text(
                    "Authorization is required before scanning can start.",
                    "Autorizzazione richiesta: la scansione non può iniziare senza un consenso esplicito."
                )
                    .to_string(),
            );
        }

        // Rete: campo config/GUI oppure rilevamento automatico con maschera reale.
        let (net, ip_locale) = if cfg.rete.trim().is_empty() {
            match net::rete_locale() {
                Some((mut n, ip)) => {
                    n.gateway = net::gateway_default();
                    (n, Some(ip))
                }
                None => {
                    return Err(language
                        .text(
                            "Could not detect the local network.",
                            "Impossibile rilevare la rete locale."
                        )
                        .to_string())
                }
            }
        } else {
            let ip = net::ip_default();
            let mut n = TargetNet::parse(cfg.rete.trim(), ip)?;
            n.gateway = net::gateway_default();
            (n, ip)
        };
        rete_desc = net.descrizione();
        logger.info(
            "scanner",
            "network",
            &format!(
                "{} ({} {}) - {}: {}",
                rete_desc,
                net.num_addresses(),
                language.text("addresses", "indirizzi"),
                language.text("local IP", "IP locale"),
                ip_locale
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| language.text("Unknown", "Sconosciuto").to_string())
            ),
        );
        if net.num_addresses() > 65536 {
            return Err(language
                .text(
                    "The network is too large (maximum supported size: /16).",
                    "La rete è troppo ampia (dimensione massima supportata: /16)."
                )
                .to_string());
        }
        if stop.load(Ordering::Relaxed) {
            interrotto = true;
            return Ok(());
        }

        let opzioni = nmap_options::NmapOptions::build(
            &cfg.nmap_options,
            &cfg.porte,
            &cfg.modalita_scan,
        );
        opzioni_desc = opzioni.descrizione(language);
        logger.info("scanner", "nmap_options", &opzioni_desc);

        let oui_db = oui::carica_oui(&base);
        let dns = net::dns_servers(net.gateway);

        progress("Starting network scan", 2);
        let (trovati, stats) = scanner::esegui_scansione(
            &net,
            &opzioni,
            oui_db,
            &dns,
            &logger,
            language,
            &stop,
            &progress,
        );
        dispositivi = trovati;
        for d in &dispositivi {
            let _ = tx.send(UiMsg::Device(d.clone()));
        }
        scrivi_risultati(
            &risultati_path,
            &sessione,
            &rete_desc,
            &opzioni.modalita,
            &opzioni_desc,
            &dispositivi,
            &scenari,
        );
        logger.info(
            "scanner",
            "statistics",
            &format!(
                "{}:{} {}:{} {}:{} {}:{} in {:.2}{}",
                language.text("devices", "dispositivi"),
                stats.dispositivi,
                language.text("with MAC", "con MAC"),
                stats.con_mac,
                language.text("with hostname", "con hostname"),
                stats.con_hostname,
                language.text("with vendor", "con produttore identificato"),
                stats.con_produttore,
                stats.secondi,
                language.text("s", "s")
            ),
        );

        if stop.load(Ordering::Relaxed) {
            interrotto = true;
            return Ok(());
        }

        // Scenari insider threat
        progress("Running security checks", 90);
        let pausa = cfg.pausa_scenari.clamp(0.0, 60.0);
        logger.info(
            "check",
            "starting_checks",
            &format!(
                "{} {} - {:.1} {} {}",
                dispositivi.len(),
                language.text("devices", "dispositivi"),
                pausa,
                language.text("s", "s"),
                language.text("pause between checks", "di pausa tra i controlli")
            ),
        );
        let scenari_trovati = scenario_engine::esegui_tutti(
            &dispositivi,
            &cfg.porte_extra,
            pausa,
            &logger,
            &stop,
            &|pct| {
                let _ = tx.send(UiMsg::Phase {
                    phase: "Running security checks".to_string(),
                    progress: pct,
                });
            },
            language,
        );
        scenari = scenari_trovati;
        for s in &scenari {
            let _ = tx.send(UiMsg::Scenario(s.clone()));
        }
        scrivi_risultati(
            &risultati_path,
            &sessione,
            &rete_desc,
            &opzioni.modalita,
            &opzioni_desc,
            &dispositivi,
            &scenari,
        );
        logger.info(
            "ghostaudit",
            "results_saved",
            &risultati_path.to_string_lossy(),
        );

        if stop.load(Ordering::Relaxed) {
            interrotto = true;
            return Ok(());
        }

        // Report PDF
        progress("Generating PDF report", 99);
        match report_engine::genera_report(
            &cartella_report,
            &sessione,
            &dispositivi,
            &scenari,
            &report_engine::ReportMeta {
                rete: &rete_desc,
                modalita: &opzioni.modalita,
                opzioni: &opzioni_desc,
                language,
            },
        ) {
            Ok(p) => {
                logger.info("report", "pdf_generated", &p.to_string_lossy());
                report_path = Some(p);
            }
            Err(e) => {
                logger.errore("report", "pdf_error", &e.to_string());
                errore = Some(format!(
                    "{}: {}",
                    language.text(
                        "PDF report generation failed",
                        "Generazione del report PDF non riuscita"
                    ),
                    e
                ));
            }
        }
        Ok(())
    })();

    if let Err(e) = esito {
        errore = Some(e.clone());
        logger.errore("ghostaudit", "error", &e);
    }
    if stop.load(Ordering::Relaxed) {
        interrotto = true;
        logger.warn(
            "ghostaudit",
            "stopped",
            language.text("Audit stopped by the user.", "Verifica interrotta dall'utente."),
        );
    }
    logger.info(
        "ghostaudit",
        "session_finished",
        &format!(
            "{}:{} {}:{} report:{}",
            language.text("devices", "dispositivi"),
            dispositivi.len(),
            language.text("checks", "controlli"),
            scenari.len(),
            report_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "-".to_string())
        ),
    );
    logger.flush_json();
    logger.chiudi();

    let secondi = inizio.elapsed().as_secs_f64();
    let _ = tx.send(UiMsg::Done(DoneInfo {
        sessione,
        log_path: logger.percorso_log.clone(),
        report: report_path,
        risultati: risultati_path,
        dispositivi: dispositivi.len(),
        scenari: scenari.len(),
        secondi,
        interrotto,
        errore,
    }));
}

// ─── GUI state ──────────────────────────────────────────────────────

struct LogRiga {
    level: String,
    text: String,
}

struct GuiApp {
    base_dir: PathBuf,
    config_path: PathBuf,
    cfg: Config,
    language: Language,
    window_language: Language,
    dark_theme: bool,
    palette: Palette,

    rete: String,
    porte: String,
    nmap_options: String,
    modalita: String,
    autorizzato: bool,
    auto_start: bool,
    pausa_scenari: f64,

    running: bool,
    stop: Arc<AtomicBool>,
    tx: Sender<UiMsg>,
    rx: Receiver<UiMsg>,
    started_at: Option<Instant>,
    elapsed: Duration,
    progress: f32,
    fase: String,
    status: String,

    log: Vec<LogRiga>,
    devices: Vec<Device>,
    scenarios: Vec<ScenarioResult>,

    sessione: String,
    ultimo_log: Option<PathBuf>,
    ultimo_report: Option<PathBuf>,
    ultimi_risultati: Option<PathBuf>,

    auto_pending: bool,
    aperto_il: Instant,
}

impl GuiApp {
    fn new(base_dir: PathBuf, no_auto: bool) -> Self {
        let config_path = base_dir.join("config.json");
        let cfg = Config::load(&config_path);
        let language = Language::from_code(&cfg.language);
        let dark_theme = cfg.dark_theme;
        let palette = if dark_theme {
            Palette::dark()
        } else {
            Palette::light()
        };
        let (tx, rx) = mpsc::channel();
        let auto_pending = cfg.auto_start && !no_auto;
        Self {
            base_dir,
            config_path,
            language,
            window_language: language,
            dark_theme,
            palette,
            rete: cfg.rete.clone(),
            porte: cfg.porte.clone(),
            nmap_options: cfg.nmap_options.clone(),
            modalita: if cfg.modalita_scan.eq_ignore_ascii_case("nuova") {
                "nuova".to_string()
            } else {
                "vecchia".to_string()
            },
            autorizzato: cfg.autorizzato,
            auto_start: cfg.auto_start,
            pausa_scenari: cfg.pausa_scenari,
            cfg,
            running: false,
            stop: Arc::new(AtomicBool::new(false)),
            tx,
            rx,
            started_at: None,
            elapsed: Duration::from_secs(0),
            progress: 0.0,
            fase: localize_phase("Waiting", language),
            status: String::new(),
            log: Vec::new(),
            devices: Vec::new(),
            scenarios: Vec::new(),
            sessione: String::new(),
            ultimo_log: None,
            ultimo_report: None,
            ultimi_risultati: None,
            auto_pending,
            aperto_il: Instant::now(),
        }
    }

    fn push_log(&mut self, level: &str, text: &str) {
        self.log.push(LogRiga {
            level: level.to_string(),
            text: text.to_string(),
        });
        if self.log.len() > 6000 {
            self.log.drain(0..1000);
        }
    }

    fn aggiorna_cfg_da_ui(&mut self) -> Config {
        self.cfg.language = self.language.code().to_string();
        self.cfg.dark_theme = self.dark_theme;
        self.cfg.rete = self.rete.clone();
        self.cfg.porte = self.porte.clone();
        self.cfg.nmap_options = self.nmap_options.clone();
        self.cfg.modalita_scan = self.modalita.clone();
        self.cfg.autorizzato = self.autorizzato;
        self.cfg.auto_start = self.auto_start;
        self.cfg.pausa_scenari = self.pausa_scenari;
        self.cfg.clone()
    }

    fn start_audit(&mut self, auto: bool) {
        if self.running {
            return;
        }
        if !self.autorizzato {
            let messaggio = self.language.text(
                "[BLOCKED] Authorization required. Check the authorization box before starting the audit.",
                "[BLOCCATO] Autorizzazione richiesta. Seleziona la casella di conferma prima di avviare la verifica."
            );
            self.push_log(
                "ALERT",
                messaggio,
            );
            self.status = self
                .language
                .text(
                    "Start blocked: authorization is required.",
                    "Avvio bloccato: è necessaria l'autorizzazione."
                )
                .to_string();
            return;
        }
        let cfg = self.aggiorna_cfg_da_ui();
        let sessione = Local::now().format("%Y-%m-%d_%H-%M-%S").to_string();
        self.sessione = sessione.clone();
        self.progress = 0.0;
        self.fase = localize_phase("Starting audit", self.language);
        self.status = format!(
            "{} - {} {}",
            self.language.text("Audit in progress", "Verifica in corso"),
            self.language.text("session", "sessione"),
            sessione
        );
        self.log.clear();
        self.devices.clear();
        self.scenarios.clear();
        self.ultimo_log = None;
        self.ultimo_report = None;
        self.ultimi_risultati = None;
        self.elapsed = Duration::from_secs(0);
        self.started_at = Some(Instant::now());
        self.running = true;
        self.stop.store(false, Ordering::SeqCst);

        if auto {
            let message = self.language.text(
                "[AUTO-START] Authorization was enabled automatically in the config. The scan starts without manual confirmation. Only scan networks you own or are authorized to assess.",
                "[AVVIO AUTOMATICO] L'autorizzazione è stata attivata dalla configurazione. La scansione parte senza conferma manuale. Verifica solo reti di tua proprietà o per cui hai ricevuto un'autorizzazione esplicita."
            );
            self.push_log(
                "WARN",
                message,
            );
        } else {
            self.push_log(
                "INFO",
                self.language
                    .text("[START] Audit started manually.", "[AVVIO] Verifica avviata manualmente."),
            );
        }

        let tx = self.tx.clone();
        let stop = self.stop.clone();
        let base = self.base_dir.clone();
        let sess = sessione.clone();
        std::thread::spawn(move || {
            esegui_audit(cfg, sess, base, tx, stop, auto);
        });
    }

    fn stop_audit(&mut self) {
        if self.running {
            self.stop.store(true, Ordering::SeqCst);
            let message = self.language.text(
                "[STOP] Stop requested. Shutting down...",
                "[ARRESTO] Richiesta di arresto in corso..."
            );
            self.push_log("WARN", message);
            self.status = self
                .language
                .text("Stop requested...", "Arresto richiesto...")
                .to_string();
        }
    }

    fn processa_messaggi(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(UiMsg::Log { level, text }) => self.push_log(&level, &text),
                Ok(UiMsg::Phase { phase, progress }) => {
                    self.fase = localize_phase(&phase, self.language);
                    self.progress = self.progress.max(progress as f32);
                }
                Ok(UiMsg::Device(d)) => self.devices.push(d),
                Ok(UiMsg::Scenario(s)) => self.scenarios.push(s),
                Ok(UiMsg::Done(info)) => {
                    self.running = false;
                    self.progress = 100.0;
                    self.elapsed = Duration::from_secs_f64(info.secondi);
                    self.started_at = None;
                    self.ultimo_log = Some(info.log_path);
                    self.ultimo_report = info.report;
                    self.ultimi_risultati = Some(info.risultati);
                    if let Some(e) = &info.errore {
                        self.fase = format!(
                            "{}: {}",
                            self.language.text("Error", "Errore"),
                            e
                        );
                        self.status = self
                            .language
                            .text(
                                "Audit finished with an error.",
                                "Verifica terminata con un errore."
                            )
                            .to_string();
                        self.push_log(
                            "ERROR",
                            &format!("[{}] {}", self.language.text("ERROR", "ERRORE"), e),
                        );
                    } else if info.interrotto {
                        self.fase = self
                            .language
                            .text("Stopped", "Interrotta")
                            .to_string();
                        self.status = format!(
                            "{} - {} {}, {} {}.",
                            self.language.text("Audit stopped", "Verifica interrotta"),
                            info.dispositivi,
                            self.language.text("devices", "dispositivi"),
                            info.scenari,
                            self.language.text("checks", "controlli")
                        );
                    } else {
                        self.fase = self
                            .language
                            .text("Complete", "Completata")
                            .to_string();
                        self.status = format!(
                            "{} {} - {} {}, {} {}.",
                            self.language.text("Completed in", "Completata in"),
                            formatta_tempo(info.secondi),
                            info.dispositivi,
                            self.language.text("devices", "dispositivi"),
                            info.scenari,
                            self.language.text("checks", "controlli")
                        );
                    }
                    self.push_log(
                        "INFO",
                        &format!(
                            "[{}] {} {} | {}:{} | {}:{}",
                            self.language.text("END", "FINE"),
                            self.language.text("session", "sessione"),
                            info.sessione,
                            self.language.text("devices", "dispositivi"),
                            info.dispositivi,
                            self.language.text("checks", "controlli"),
                            info.scenari
                        ),
                    );
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    fn salva_config(&mut self) {
        let cfg = self.aggiorna_cfg_da_ui();
        match cfg.save(&self.config_path) {
            Ok(_) => {
                self.cfg = cfg;
                self.push_log(
                    "INFO",
                    &format!(
                        "[{}] {} {}",
                        self.language.text("CONFIG", "CONFIGURAZIONE"),
                        self.language.text("Saved to", "Salvata in"),
                        self.config_path.to_string_lossy()
                    ),
                );
            }
            Err(e) => self.push_log(
                "ERROR",
                &format!(
                    "[{}] {}: {}",
                    self.language.text("CONFIG", "CONFIGURAZIONE"),
                    self.language.text("Error", "Errore"),
                    e
                ),
            ),
        }
    }

    fn apri_cartella(&mut self, path: &Path) {
        let mut cmd = std::process::Command::new("explorer");
        cmd.arg(path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let _ = cmd.spawn();
    }

    fn esporta_json(&mut self) {
        let source = match &self.ultimi_risultati {
            Some(p) => p.clone(),
            None => {
                self.push_log(
                    "WARN",
                    self.language.text(
                        "[EXPORT] No results are available to export.",
                        "[ESPORTAZIONE] Non sono disponibili risultati da esportare."
                    ),
                );
                return;
            }
        };
        let nome = format!(
            "export_{}.json",
            if self.sessione.is_empty() {
                Local::now().format("%Y-%m-%d_%H-%M-%S").to_string()
            } else {
                self.sessione.clone()
            }
        );
        let dest = self.base_dir.join(nome);
        match std::fs::copy(&source, &dest) {
            Ok(_) => self.push_log(
                "INFO",
                &format!(
                    "[{}] {} {}",
                    self.language.text("EXPORT", "ESPORTAZIONE"),
                    self.language.text("JSON exported to", "File JSON esportato in"),
                    dest.to_string_lossy()
                ),
            ),
            Err(e) => self.push_log(
                "ERROR",
                &format!(
                    "[{}] {}: {}",
                    self.language.text("EXPORT", "ESPORTAZIONE"),
                    self.language.text("Error", "Errore"),
                    e
                ),
            ),
        }
    }
}

fn formatta_tempo(secondi: f64) -> String {
    let centesimi = (secondi.max(0.0) * 100.0).round() as u64;
    let ore = centesimi / 360000;
    let minuti = (centesimi % 360000) / 6000;
    let sec = (centesimi % 6000) / 100;
    let cs = centesimi % 100;
    if ore > 0 {
        format!("{:02}:{:02}:{:02}.{:02}", ore, minuti, sec, cs)
    } else {
        format!("{:02}:{:02}.{:02}", minuti, sec, cs)
    }
}

fn colore_livello(level: &str, palette: Palette) -> Color32 {
    match level {
        "WARN" => palette.warning,
        "ALERT" => palette.alert,
        "ERROR" => palette.error,
        _ => palette.text,
    }
}

fn dettagli_scenario(s: &ScenarioResult, language: Language) -> String {
    let mut parti = Vec::new();
    if let Some(p) = &s.porte_aperte {
        if !p.is_empty() {
            parti.push(format!(
                "{}: {}",
                language.text("Open TCP ports", "Porte TCP aperte"),
                p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")
            ));
        }
    }
    if let Some(smb) = s.smb_aperto {
        parti.push(format!(
            "SMB (445): {}",
            match (smb, language) {
                (true, Language::English) => "reachable",
                (false, Language::English) => "not reachable",
                (true, Language::Italian) => "raggiungibile",
                (false, Language::Italian) => "non raggiungibile",
            }
        ));
    }
    if let Some(t) = &s.tentativi {
        parti.push(format!(
            "{}: {} ({})",
            language.text("Simulated SSH checks", "Verifiche SSH simulate"),
            t.len(),
            language.text("no login attempted", "nessun accesso tentato")
        ));
    }
    if let Some(inv) = s.inviato {
        parti.push(format!(
            "{}: {}",
            language.text("HTTP response received", "Risposta HTTP ricevuta"),
            match (inv, language) {
                (true, Language::English) => "yes",
                (false, Language::English) => "no",
                (true, Language::Italian) => "sì",
                (false, Language::Italian) => "no",
            }
        ));
    }
    if let Some(n) = &s.nota {
        parti.push(localize_note(n, language));
    }
    if parti.is_empty() {
        "-".to_string()
    } else {
        parti.join(" | ")
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.processa_messaggi();
        applica_tema(ctx, self.palette, self.dark_theme);
        if self.window_language != self.language {
            self.window_language = self.language;
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(
                self.language
                    .text(
                        "GhostAudit Rust - Network Security Audit",
                        "GhostAudit Rust - Verifica della sicurezza di rete",
                    )
                    .to_string(),
            ));
        }

        // Auto-start after ~700 ms
        if self.auto_pending && self.aperto_il.elapsed() >= Duration::from_millis(700) {
            self.auto_pending = false;
            if !self.running {
                self.autorizzato = true;
                self.auto_start = true;
                let message = self.language.text(
                    "[AUTO-START] Authorization was enabled automatically. Only continue on networks you own or are authorized to assess.",
                    "[AVVIO AUTOMATICO] L'autorizzazione è stata attivata automaticamente. Procedi solo su reti di tua proprietà o per cui hai ricevuto un'autorizzazione esplicita."
                );
                self.push_log("WARN", message);
                self.start_audit(true);
            }
        }

        if self.running {
            if let Some(t0) = self.started_at {
                self.elapsed = t0.elapsed();
            }
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(self.palette.bg)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("contenuto_principale")
                    .auto_shrink([false, false])
                    .drag_to_scroll(false)
                    .show(ui, |ui| {
                        ui.add_space(4.0);
                        self.ui_intestazione(ui);
                        ui.add_space(10.0);
                        self.ui_configurazione(ui);
                        ui.add_space(10.0);
                        self.ui_controlli(ui);
                        ui.add_space(10.0);
                        self.ui_tabelle(ui);
                        ui.add_space(10.0);
                        self.ui_log(ui);
                        ui.add_space(10.0);
                        self.ui_footer(ui);
                        ui.add_space(8.0);
                    });
            });

        if self.running || self.auto_pending {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}

impl GuiApp {
    fn ui_intestazione(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let palette = self.palette;
        scheda(palette).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("GhostAudit")
                            .size(27.0)
                            .strong()
                            .color(palette.accent),
                    );
                    ui.label(
                        egui::RichText::new(
                            language.text(
                                "Network security audit • only scan networks you own or are authorized to assess",
                                "Verifica di sicurezza della rete • controlla solo reti di tua proprietà o autorizzate"
                            ),
                        )
                        .size(12.0)
                        .color(palette.muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let stato_colore = if self.running {
                        palette.accent_secondary
                    } else if self.ultimo_report.is_some() {
                        palette.accent
                    } else {
                        palette.muted
                    };
                    if !self.status.is_empty() {
                        ui.label(
                            egui::RichText::new(&self.status)
                                .size(13.0)
                                .strong()
                                .color(stato_colore),
                        );
                        ui.add_space(12.0);
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(language.text("Language:", "Lingua:"))
                                .size(12.0)
                                .color(palette.muted),
                        );
                        let mut selected_language = self.language;
                        egui::ComboBox::from_id_salt("language_selector")
                            .selected_text(self.language.code())
                            .width(65.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut selected_language,
                                    Language::English,
                                    "EN",
                                );
                                ui.selectable_value(
                                    &mut selected_language,
                                    Language::Italian,
                                    "IT",
                                );
                            });
                        if selected_language != self.language {
                            self.language = selected_language;
                            self.cfg.language = selected_language.code().to_string();
                        }
                        ui.add_space(8.0);
                        let theme_icon = if self.dark_theme {
                            "\u{263E}"
                        } else {
                            "\u{2600}"
                        };
                        let theme_tooltip = if self.dark_theme {
                            language.text(
                                "Dark theme active — click to switch to light",
                                "Tema scuro attivo — clicca per passare al tema chiaro",
                            )
                        } else {
                            language.text(
                                "Light theme active — click to switch to dark",
                                "Tema chiaro attivo — clicca per passare al tema scuro",
                            )
                        };
                        let theme_button = egui::Button::new(
                            egui::RichText::new(theme_icon)
                                .size(18.0)
                                .strong()
                                .color(if self.dark_theme {
                                    palette.accent_secondary
                                } else {
                                    palette.warning
                                }),
                        );
                        if ui
                            .add_sized(egui::vec2(34.0, 34.0), theme_button)
                            .on_hover_text(theme_tooltip)
                            .clicked()
                        {
                            self.dark_theme = !self.dark_theme;
                            self.cfg.dark_theme = self.dark_theme;
                            self.palette = if self.dark_theme {
                                Palette::dark()
                            } else {
                                Palette::light()
                            };
                        }
                    });
                });
            });
        });
    }

    fn ui_configurazione(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let palette = self.palette;
        scheda(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(language.text("Choose a network", "Seleziona una rete"))
                        .size(17.0)
                        .strong()
                        .color(palette.text),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.rete)
                        .desired_width(260.0)
                        .hint_text(language.text("IP / CIDR", "IP / CIDR")),
                );
                if ui.button(language.text("Detect local network", "Rileva rete locale")).clicked() {
                    match net::rete_locale() {
                        Some((n, _)) => {
                            self.rete = n.descrizione();
                            self.push_log(
                                "INFO",
                                &format!(
                                    "[{}] {} {}",
                                    language.text("NETWORK", "RETE"),
                                    language.text("Detected", "Rilevata"),
                                    self.rete
                                ),
                            );
                        }
                        None => self.push_log(
                            "WARN",
                            language.text(
                                "[NETWORK] Could not detect the local network.",
                                "[RETE] Impossibile rilevare la rete locale."
                            ),
                        ),
                    }
                }
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let auth = ui.checkbox(
                    &mut self.autorizzato,
                    language.text(
                        "I confirm that I own this network or have permission to scan it",
                        "Confermo di essere proprietario di questa rete o di avere l'autorizzazione a verificarla"
                    ),
                );
                if auth.changed() && self.autorizzato {
                    self.push_log(
                        "WARN",
                        language.text(
                            "[AUTHORIZATION] User confirmed permission. Only scan networks you own or have written authorization to assess.",
                            "[AUTORIZZAZIONE] L'utente ha confermato il permesso. Verifica solo reti di tua proprietà o per cui hai un'autorizzazione esplicita."
                        ),
                    );
                }
            });

            ui.add_space(4.0);
            egui::CollapsingHeader::new(language.text("Advanced settings", "Impostazioni avanzate"))
                .id_salt("impostazioni_avanzate")
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(language.text("Discovery mode:", "Modalità di rilevamento:"))
                                .color(palette.muted),
                        );
                        ui.radio_value(
                            &mut self.modalita,
                            "vecchia".to_string(),
                            language.text("Traditional", "Tradizionale"),
                        );
                        ui.radio_value(
                            &mut self.modalita,
                            "nuova".to_string(),
                            language.text("Extended", "Estesa"),
                        );

                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(language.text("Ports:", "Porte:"))
                                .color(palette.muted),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.porte)
                                .desired_width(230.0)
                                .hint_text("21,22,80,443"),
                        );
                    });
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(language.text(
                            "Additional Nmap-style options:",
                            "Opzioni aggiuntive in stile Nmap:"
                        )).color(palette.muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.nmap_options)
                                .desired_width(280.0)
                                .hint_text("-sV -O -T4"),
                        );
                        ui.label(
                            egui::RichText::new(language.text("(advanced users)", "(per utenti esperti)"))
                                .size(11.0)
                                .color(palette.muted),
                        );
                    });
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(language.text(
                            "Pause between checks (seconds):",
                            "Pausa tra i controlli (secondi):"
                        )).color(palette.muted));
                        ui.add(
                            egui::DragValue::new(&mut self.pausa_scenari)
                                .speed(0.5)
                                .range(0.0..=30.0),
                        );
                        ui.add_space(10.0);
                        ui.checkbox(
                            &mut self.auto_start,
                            language.text("Start automatically when opened", "Avvia automaticamente all'apertura"),
                        );
                        if self.auto_start && self.auto_pending {
                            ui.label(
                                    egui::RichText::new(language.text(
                                        "(starting in less than a second)",
                                        "(avvio tra meno di un secondo)"
                                    ))
                                    .size(11.0)
                                    .color(palette.warning),
                            );
                        }
                    });
                    ui.add_space(4.0);
                });
            });
    }

    fn ui_controlli(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let palette = self.palette;
        scheda(palette).show(ui, |ui| {
            ui.label(
                egui::RichText::new(language.text("Run the audit", "Esegui la verifica"))
                    .size(17.0)
                    .strong()
                    .color(palette.text),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let avvia = egui::Button::new(
                    egui::RichText::new(language.text("Start audit", "Avvia verifica"))
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(palette.accent_button)
                .min_size(egui::vec2(145.0, 38.0));
                if ui.add_enabled(!self.running, avvia).clicked() {
                    self.start_audit(false);
                }

                let ferma = egui::Button::new(
                    egui::RichText::new(language.text("Stop", "Arresta"))
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(palette.alert_button)
                .min_size(egui::vec2(90.0, 38.0));
                if ui.add_enabled(self.running, ferma).clicked() {
                    self.stop_audit();
                }

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(formatta_tempo(self.elapsed.as_secs_f64()))
                        .monospace()
                        .size(23.0)
                        .strong()
                        .color(palette.text),
                );

                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new(language.text("Current step", "Fase corrente"))
                            .size(11.0)
                            .color(palette.muted),
                    );
                    ui.label(
                        egui::RichText::new(if self.fase.is_empty() {
                            language.text("Waiting", "In attesa")
                        } else {
                            &self.fase
                        })
                        .strong()
                        .color(palette.accent_secondary),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "{} {}   •   {} {}",
                            self.devices.len(),
                            language.text("devices", "dispositivi"),
                            self.scenarios.len(),
                            language.text("checks", "controlli")
                        ))
                        .size(12.0)
                        .color(palette.muted),
                    );
                });
            });

            ui.add_space(8.0);
            let barra = egui::ProgressBar::new(self.progress / 100.0)
                .desired_width(ui.available_width())
                .fill(palette.accent_secondary)
                .text(format!(
                    "{}: {:.0}%",
                    language.text("Progress", "Avanzamento"),
                    self.progress
                ))
                .animate(self.running);
            ui.add(barra);
        });
    }

    fn ui_log(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let palette = self.palette;
        scheda(palette).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(language.text("Recent activity", "Attività recenti"))
                        .size(16.0)
                        .strong()
                        .color(palette.text),
                );
                ui.label(
                    egui::RichText::new(language.text("Audit progress messages", "Messaggi sullo stato della verifica"))
                        .size(11.0)
                        .color(palette.muted),
                );
            });
            ui.add_space(6.0);
            egui::Frame::default()
                .fill(palette.panel2)
                .stroke(egui::Stroke::new(1.0_f32, palette.border))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("registro_attivita")
                        .stick_to_bottom(true)
                        .max_height(165.0)
                        .auto_shrink([false, false])
                        .drag_to_scroll(false)
                        .show(ui, |ui| {
                            if self.log.is_empty() {
                                ui.label(
                                    egui::RichText::new(
                                        language.text(
                                            "No messages yet. Audit updates will appear here.",
                                            "Nessun messaggio. Qui appariranno gli aggiornamenti della verifica."
                                        ),
                                    )
                                    .monospace()
                                    .size(11.0)
                                    .color(palette.muted),
                                );
                            }
                            for riga in &self.log {
                                ui.label(
                                    egui::RichText::new(&riga.text)
                                        .monospace()
                                        .size(11.0)
                                        .color(colore_livello(&riga.level, palette)),
                                );
                            }
                        });
                });
        });
    }

    fn ui_tabelle(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let palette = self.palette;
        ui.columns(2, |cols| {
            // Devices
            cols[0].label(
                egui::RichText::new(format!(
                    "{} ({})",
                    language.text("Devices found", "Dispositivi rilevati"),
                    self.devices.len()
                ))
                    .strong()
                    .color(palette.text),
            );
            scheda(palette).show(&mut cols[0], |ui| {
                egui::ScrollArea::both()
                    .id_salt("tabella_dispositivi_scroll")
                    .max_height(190.0)
                    .auto_shrink([false, false])
                    .drag_to_scroll(false)
                    .show(ui, |ui| {
                        if self.devices.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    language.text(
                                        "Devices found during the audit will appear here.",
                                        "I dispositivi rilevati durante la verifica appariranno qui."
                                    ),
                                )
                                    .size(11.0)
                                    .color(palette.muted),
                            );
                            return;
                        }
                        egui::Grid::new("tabella_dispositivi")
                            .striped(true)
                            .num_columns(6)
                            .spacing([10.0, 3.0])
                            .show(ui, |ui| {
                                for h in [
                                    "IP",
                                    language.text("Hostname", "Nome host"),
                                    "MAC",
                                    language.text("Vendor", "Produttore"),
                                    language.text("Open TCP ports", "Porte TCP aperte"),
                                    language.text("OS estimate", "SO stimato"),
                                ] {
                                    ui.label(
                                        egui::RichText::new(h)
                                            .strong()
                                            .size(11.0)
                                            .color(palette.accent_secondary),
                                    );
                                }
                                ui.end_row();
                                for d in &self.devices {
                                    ui.label(
                                        egui::RichText::new(&d.ip)
                                            .monospace()
                                            .size(11.0)
                                            .color(palette.text),
                                    );
                                    ui.label(
                                        egui::RichText::new(display_value(&d.hostname, language))
                                            .size(11.0)
                                            .color(palette.text),
                                    );
                                    ui.label(
                                        egui::RichText::new(display_value(&d.mac, language))
                                            .monospace()
                                            .size(10.5)
                                            .color(palette.text),
                                    );
                                    ui.label(
                                        egui::RichText::new(display_value(&d.produttore, language))
                                            .size(11.0)
                                            .color(palette.muted),
                                    );
                                    let porte = if d.porte_aperte.is_empty() {
                                        "-".to_string()
                                    } else {
                                        d.porte_aperte
                                            .iter()
                                            .map(|p| p.to_string())
                                            .collect::<Vec<_>>()
                                            .join(",")
                                    };
                                    ui.label(
                                        egui::RichText::new(porte)
                                            .monospace()
                                            .size(10.5)
                                            .color(palette.text),
                                    );
                                    ui.label(
                                        egui::RichText::new(display_value(&d.so, language))
                                            .size(10.0)
                                            .color(palette.muted),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            });

            // Checks
            cols[1].label(
                egui::RichText::new(format!(
                    "{} ({})",
                    language.text("Checks completed", "Controlli completati"),
                    self.scenarios.len()
                ))
                    .strong()
                    .color(palette.text),
            );
            scheda(palette).show(&mut cols[1], |ui| {
                egui::ScrollArea::both()
                    .id_salt("tabella_scenari_scroll")
                    .max_height(190.0)
                    .auto_shrink([false, false])
                    .drag_to_scroll(false)
                    .show(ui, |ui| {
                        if self.scenarios.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    language.text(
                                        "Check results will appear here.",
                                        "I risultati dei controlli appariranno qui."
                                    ),
                                )
                                    .size(11.0)
                                    .color(palette.muted),
                            );
                            return;
                        }
                        egui::Grid::new("tabella_scenari")
                            .striped(true)
                            .num_columns(4)
                            .spacing([10.0, 3.0])
                            .show(ui, |ui| {
                                for h in [
                                    language.text("Check", "Controllo"),
                                    language.text("Device", "Dispositivo"),
                                    language.text("Finding", "Esito"),
                                    language.text("Details", "Dettagli"),
                                ] {
                                    ui.label(
                                        egui::RichText::new(h)
                                            .strong()
                                            .size(11.0)
                                            .color(palette.accent_secondary),
                                    );
                                }
                                ui.end_row();
                                for s in &self.scenarios {
                                    ui.label(
                                        egui::RichText::new(scenario_label(&s.scenario, language))
                                            .size(10.0)
                                            .color(palette.text),
                                    );
                                    ui.label(
                                        egui::RichText::new(&s.target).monospace().size(10.0),
                                    );
                                    let (testo, colore) = if s.rilevabile {
                                        (
                                            language.text(
                                                "Potential exposure observed",
                                                "Potenziale esposizione rilevata"
                                            ),
                                            palette.alert,
                                        )
                                    } else {
                                        (
                                            language.text(
                                                "Not observed by this check",
                                                "Non rilevata da questo controllo"
                                            ),
                                            palette.accent,
                                        )
                                    };
                                    ui.label(
                                        egui::RichText::new(testo)
                                            .size(10.5)
                                            .strong()
                                            .color(colore),
                                    );
                                    ui.label(
                                        egui::RichText::new(dettagli_scenario(s, language))
                                            .size(9.5)
                                            .color(palette.muted),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            });
        });
    }

    fn ui_footer(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let palette = self.palette;
        scheda(palette).show(ui, |ui| {
            ui.label(
                egui::RichText::new(language.text("Files and settings", "File e impostazioni"))
                    .size(15.0)
                    .strong()
                    .color(palette.text),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button(language.text("Open logs", "Apri registri")).clicked() {
                    let log_dir = self
                        .ultimo_log
                        .as_deref()
                        .and_then(Path::parent)
                        .filter(|dir| dir.is_dir())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| self.base_dir.join("logs"));
                    self.apri_cartella(&log_dir);
                }
                if ui.button(language.text("Open PDF report", "Apri report PDF")).clicked() {
                    match self.ultimo_report.clone() {
                        Some(p) => self.apri_cartella(&p),
                        None => {
                            self.push_log(
                                "WARN",
                                language.text(
                                    "[REPORT] No report is available yet.",
                                    "[REPORT] Non è ancora disponibile alcun report."
                                ),
                            );
                            self.apri_cartella(&self.base_dir.join("reports"));
                        }
                    }
                }
                if ui.button(language.text("Export JSON data", "Esporta dati JSON")).clicked() {
                    self.esporta_json();
                }
                if ui.button(language.text("Save settings", "Salva impostazioni")).clicked() {
                    self.salva_config();
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "{}: {}",
                        language.text("Session", "Sessione"),
                        if self.sessione.is_empty() {
                            "-"
                        } else {
                            &self.sessione
                        }
                    ))
                    .size(11.0)
                    .color(palette.muted),
                );
                if let Some(r) = &self.ultimo_report {
                    ui.label(
                        egui::RichText::new(language.text("PDF report ready", "Report PDF pronto"))
                            .size(11.0)
                            .color(palette.accent),
                    )
                    .on_hover_text(r.to_string_lossy());
                }
            });
        });
    }
}

fn applica_tema(ctx: &egui::Context, palette: Palette, dark_theme: bool) {
    let mut visuals = if dark_theme {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = palette.bg;
    visuals.window_fill = palette.panel;
    visuals.extreme_bg_color = if dark_theme {
        Color32::from_rgb(9, 12, 16)
    } else {
        Color32::WHITE
    };
    visuals.override_text_color = Some(palette.text);
    visuals.selection.bg_fill = if dark_theme {
        Color32::from_rgb(43, 82, 71)
    } else {
        Color32::from_rgb(190, 225, 211)
    };
    visuals.widgets.noninteractive.bg_fill = palette.panel;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, palette.border);
    visuals.widgets.inactive.bg_fill = palette.panel2;
    visuals.widgets.inactive.weak_bg_fill = palette.panel2;
    visuals.widgets.hovered.bg_fill = if dark_theme {
        Color32::from_rgb(47, 59, 72)
    } else {
        Color32::from_rgb(224, 232, 240)
    };
    visuals.widgets.active.bg_fill = if dark_theme {
        Color32::from_rgb(56, 70, 84)
    } else {
        Color32::from_rgb(211, 224, 237)
    };

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    style.spacing.scroll.bar_width = 12.0;
    style.spacing.scroll.handle_min_length = 28.0;
    style.spacing.scroll.bar_inner_margin = 2.0;
    style.spacing.scroll.foreground_color = true;
    ctx.set_style(style);
}

fn main() {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let startup_config = Config::load(&exe_dir.join("config.json"));
    let startup_language = Language::from_code(&startup_config.language);
    let startup_dark_theme = startup_config.dark_theme;
    let window_title = startup_language.text(
        "GhostAudit Rust - Network Security Audit",
        "GhostAudit Rust - Verifica della sicurezza di rete",
    );
    let no_auto = std::env::args().any(|a| a == "--no-auto");

    let opzioni = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1220.0, 880.0])
            .with_min_inner_size([980.0, 720.0])
            .with_title(window_title),
        ..Default::default()
    };

    let risultato = eframe::run_native(
        window_title,
        opzioni,
        Box::new(move |cc| {
            let palette = if startup_dark_theme {
                Palette::dark()
            } else {
                Palette::light()
            };
            applica_tema(&cc.egui_ctx, palette, startup_dark_theme);
            Ok(Box::new(GuiApp::new(exe_dir, no_auto)))
        }),
    );
    if let Err(e) = risultato {
        eprintln!(
            "{}: {}",
            startup_language.text("GUI startup error", "Errore di avvio dell'interfaccia grafica"),
            e
        );
    }
}
