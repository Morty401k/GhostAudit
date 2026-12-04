//! Four security checks adapted from the previous scenario engine.

use crate::localization::{display_value, scenario_label, Language};
use crate::logger::Logger;
use crate::net::esito_tcp;
use crate::scanner::Device;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const TIMEOUT_SCENARIO: f64 = 1.0;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tentativo {
    pub utente: String,
    pub esito: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub scenario: String,
    pub target: String,
    pub rilevabile: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub porte_aperte: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_aperto: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_aperto: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tentativi: Option<Vec<Tentativo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successo: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviato: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nota: Option<String>,
}

impl ScenarioResult {
    fn base(scenario: &str, target: &str) -> Self {
        Self {
            scenario: scenario.to_string(),
            target: target.to_string(),
            rilevabile: false,
            porte_aperte: None,
            smb_aperto: None,
            shares: None,
            ssh_aperto: None,
            tentativi: None,
            successo: None,
            inviato: None,
            nota: None,
        }
    }
}

fn pausa(secondi: f64, stop: &AtomicBool) -> bool {
    let fine = Instant::now() + Duration::from_secs_f64(secondi.max(0.0));
    while Instant::now() < fine {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !stop.load(Ordering::Relaxed)
}

// CHECK 1 - Port exposure
fn scenario_port_scan(
    ip: &str,
    porte_extra: &[u16],
    logger: &Logger,
    stop: &AtomicBool,
    language: Language,
) -> ScenarioResult {
    let nome = "port_scan_silenzioso";
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("started", "avviato")
        ),
        &format!("{{\"target\":\"{}\"}}", ip),
    );
    let mut porte: Vec<u16> = vec![21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080];
    for p in porte_extra {
        if !porte.contains(p) {
            porte.push(*p);
        }
    }
    let ip_addr: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            let mut r = ScenarioResult::base(nome, ip);
            r.nota = Some(language.text("Invalid IP address.", "Indirizzo IP non valido.").to_string());
            return r;
        }
    };
    let mut trovate = Vec::new();
    for porta in porte {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let addr = SocketAddr::new(ip_addr, porta);
        if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_secs_f64(TIMEOUT_SCENARIO)) {
            let _ = s.shutdown(std::net::Shutdown::Both);
            trovate.push(porta);
            logger.warn(
                "check",
                &format!(
                    "[{}] {}",
                    scenario_label(nome, language),
                    language.text("open_port", "porta_aperta")
                ),
                &format!("{{\"ip\":\"{}\",\"port\":{}}}", ip, porta),
            );
        }
    }
    let mut r = ScenarioResult::base(nome, ip);
    r.rilevabile = !trovate.is_empty();
    r.porte_aperte = Some(trovate);
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("completed", "completato")
        ),
        &format!("{{\"potential_exposure_observed\":{}}}", r.rilevabile),
    );
    r
}

// CHECK 2 - SMB service exposure
fn scenario_smb_enum(
    ip: &str,
    logger: &Logger,
    _stop: &AtomicBool,
    language: Language,
) -> ScenarioResult {
    let nome = "smb_enumerazione";
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("started", "avviato")
        ),
        &format!("{{\"target\":\"{}\"}}", ip),
    );
    let ip_addr: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => return ScenarioResult::base(nome, ip),
    };
    let aperto = esito_tcp_v4(ip_addr, 445);
    let mut r = ScenarioResult::base(nome, ip);
    r.smb_aperto = Some(aperto);
    r.shares = Some(Vec::new());
    if !aperto {
        logger.info(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("SMB_closed", "SMB_chiuso")
            ),
            &format!("{{\"ip\":\"{}\"}}", ip),
        );
        r.rilevabile = false;
        r.nota = Some(
            language
                .text("Port 445 is closed.", "La porta TCP 445 risulta chiusa.")
                .to_string(),
        );
        return r;
    }
    logger.alert(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("SMB_reachable", "SMB_raggiungibile")
        ),
        &format!(
            "{{\"ip\":\"{}\",\"note\":\"{}\"}}",
            ip,
            language.text(
                "SMB service is exposed; shared-folder access may be possible",
                "Il servizio SMB è raggiungibile; l'accesso alle cartelle condivise potrebbe essere possibile"
            )
        ),
    );
    r.rilevabile = true;
    r.nota = Some(
        language.text(
            "Shared-folder enumeration was not performed. This check only verifies whether the SMB service is reachable.",
            "Non è stata eseguita l'enumerazione delle cartelle condivise. Questo controllo verifica esclusivamente la raggiungibilità del servizio SMB."
        )
            .to_string(),
    );
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("completed", "completato")
        ),
        "{\"potential_exposure_observed\":true}",
    );
    r
}

fn esito_tcp_v4(ip: IpAddr, porta: u16) -> bool {
    // Only a successful connection (Open) counts as an exposed service.
    // ConnectionRefused (Up) means the host is active but the port is closed.
    match ip {
        IpAddr::V4(v4) => {
            esito_tcp(v4, porta, Duration::from_secs_f64(TIMEOUT_SCENARIO))
                == crate::net::EsitoTcp::Open
        }
        IpAddr::V6(_) => false,
    }
}

// CHECK 3 - SSH service exposure
fn scenario_ssh_debole(
    ip: &str,
    logger: &Logger,
    stop: &AtomicBool,
    language: Language,
) -> ScenarioResult {
    let nome = "ssh_credenziali_deboli";
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("started", "avviato")
        ),
        &format!("{{\"target\":\"{}\"}}", ip),
    );
    let ip_addr: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => return ScenarioResult::base(nome, ip),
    };
    let aperto = esito_tcp_v4(ip_addr, 22);
    let mut r = ScenarioResult::base(nome, ip);
    r.ssh_aperto = Some(aperto);
    if !aperto {
        logger.info(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("SSH_closed", "SSH_chiuso")
            ),
            &format!("{{\"ip\":\"{}\"}}", ip),
        );
        r.rilevabile = false;
        r.successo = Some(false);
        r.nota = Some(
            language
                .text("Port 22 is closed.", "La porta TCP 22 risulta chiusa.")
                .to_string(),
        );
        return r;
    }

    let credenziali = [
        ("admin", "admin"),
        ("root", "root"),
        ("user", "password"),
        ("pi", "raspberry"),
        ("admin", "1234"),
    ];
    let mut tentativi = Vec::new();
    for (utente, _password) in credenziali {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // No real authentication is attempted; unverified successes are never reported.
        logger.warn(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("simulated_attempt", "tentativo_simulato")
            ),
            &format!("{{\"ip\":\"{}\",\"username\":\"{}\"}}", ip, utente),
        );
        tentativi.push(Tentativo {
            utente: utente.to_string(),
            esito: "simulated".to_string(),
        });
    }

    r.rilevabile = true; // SSH service is exposed.
    r.successo = Some(false);
    r.tentativi = Some(tentativi);
    r.nota = Some(
        language.text(
            "No SSH login was attempted. The listed attempts are simulations only; no successful login is claimed.",
            "Non è stato tentato alcun accesso SSH. I tentativi elencati sono simulazioni e non indicano autenticazioni riuscite."
        )
            .to_string(),
    );
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("completed", "completato")
        ),
        "{\"ssh_open\":true,\"login_successful\":false,\"attempts\":\"simulated\"}",
    );
    r
}

// CHECK 4 - Simulated data transfer (synthetic file over HTTP)
fn scenario_esfiltrazione(
    ip: &str,
    logger: &Logger,
    _stop: &AtomicBool,
    language: Language,
) -> ScenarioResult {
    let nome = "esfiltrazione_simulata";
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("started", "avviato")
        ),
        &format!("{{\"target\":\"{}\"}}", ip),
    );

    let contenuto = format!(
        "{{\"simulation\":true,\"synthetic_data\":\"This is not a real document.\",\"timestamp\":\"{}\"}}",
        Local::now().format("%Y-%m-%dT%H:%M:%S")
    );
    let percorso = std::env::temp_dir().join("ghostaudit_test.json");
    match std::fs::write(&percorso, &contenuto) {
        Ok(_) => logger.warn(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("test_file_created", "file_di_test_creato")
            ),
            &format!(
                "{{\"path\":\"{}\",\"size\":\"{}B\"}}",
                percorso.to_string_lossy(),
                contenuto.len()
            ),
        ),
        Err(e) => logger.errore(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("temporary_file_error", "errore_file_temporaneo")
            ),
            &e.to_string(),
        ),
    }

    let mut inviato = false;
    let url = format!("http://{}/upload", ip);
    if let Ok(addr) = format!("{}:80", ip).parse::<SocketAddr>() {
        if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
            let richiesta = format!(
                "POST /upload HTTP/1.0\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ip,
                contenuto.len(),
                contenuto
            );
            if s.write_all(richiesta.as_bytes()).is_ok() {
                let mut risposta = [0u8; 1024];
                if let Ok(n) = s.read(&mut risposta) {
                    let testo = String::from_utf8_lossy(&risposta[..n]);
                    if testo.starts_with("HTTP/") {
                        inviato = true;
                    }
                }
            }
        }
    }
    if inviato {
        logger.alert(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("DATA_SENT", "DATI_INVIATI")
            ),
            &format!(
                "{{\"url\":\"{}\",\"size\":\"{}B\"}}",
                url,
                contenuto.len()
            ),
        );
    } else {
        logger.info(
            "check",
            &format!(
                "[{}] {}",
                scenario_label(nome, language),
                language.text("server_did_not_respond", "server_senza_risposta")
            ),
            &format!(
                "{{\"note\":\"{}\"}}",
                language.text(
                    "No /upload endpoint responded; this is normal in a test environment.",
                    "Nessun endpoint /upload ha risposto; è un comportamento normale in un ambiente di test."
                )
            ),
        );
    }
    let _ = std::fs::remove_file(&percorso);

    let mut r = ScenarioResult::base(nome, ip);
    r.inviato = Some(inviato);
    r.rilevabile = inviato;
    logger.info(
        "check",
        &format!(
            "[{}] {}",
            scenario_label(nome, language),
            language.text("completed", "completato")
        ),
        &format!("{{\"data_transfer_accepted\":{}}}", inviato),
    );
    r
}

/// Runs all four checks on each device, in sequence.
pub fn esegui_tutti(
    dispositivi: &[Device],
    porte_extra: &[u16],
    pausa_secondi: f64,
    logger: &Logger,
    stop: &AtomicBool,
    progress: &dyn Fn(u8),
    language: Language,
) -> Vec<ScenarioResult> {
    let mut risultati = Vec::new();
    if dispositivi.is_empty() {
        logger.warn(
            "check",
            "no_devices",
            language.text(
                "The scanner returned an empty device list.",
                "La scansione non ha rilevato dispositivi."
            ),
        );
        return risultati;
    }
    let totale = dispositivi.len() * 4;
    let mut fatti = 0usize;
    for dispositivo in dispositivi {
        let ip = dispositivo.ip.as_str();
        logger.info(
            "check",
            "target",
            &format!("{} ({})", ip, display_value(&dispositivo.hostname, language)),
        );
        // The port check has a different signature because it accepts extra ports.
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let r = scenario_port_scan(ip, porte_extra, logger, stop, language);
        risultati.push(r);
        fatti += 1;
        progress(90 + (9 * fatti / totale) as u8);
        if !pausa(pausa_secondi, stop) {
            break;
        }

        let funzioni: [fn(&str, &Logger, &AtomicBool, Language) -> ScenarioResult; 3] = [
            scenario_smb_enum,
            scenario_ssh_debole,
            scenario_esfiltrazione,
        ];
        let mut interrotto = false;
        for (i, funzione) in funzioni.iter().enumerate() {
            if stop.load(Ordering::Relaxed) {
                interrotto = true;
                break;
            }
            let r = funzione(ip, logger, stop, language);
            risultati.push(r);
            fatti += 1;
            progress(90 + (9 * fatti / totale) as u8);
            if i + 1 < funzioni.len() && !pausa(pausa_secondi, stop) {
                interrotto = true;
                break;
            }
        }
        if interrotto {
            break;
        }
    }
    logger.info(
        "check",
        "checks_completed",
        &format!(
            "{} {}",
            risultati.len(),
            language.text("results", "risultati")
        ),
    );
    risultati
}
