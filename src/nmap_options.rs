//! Parses Nmap-style options and detects services from available banners.
//!
//! -sT / (default)  TCP connect scan
//! -sS              Simulated "stealth" mode (shorter connection timeout)
//! -sV              Service/version detection from banners
//! -O               Estimate OS from TTL, MAC vendor, hostname, and ports
//! -Pn              Skip host discovery
//! -A               Alias for -sS -sV -O
//! -T0..-T5         Timing profiles
//! -v / -vv         Verbosity
//! -p 1-1024,3389   Ports/ranges

use std::collections::BTreeMap;
use crate::localization::{scan_mode_label, Language};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Timing values: (timeout, max threads, pause between hosts).
pub const TIMING: [(f64, usize, f64); 6] = [
    (2.0, 10, 0.50),
    (1.0, 20, 0.20),
    (0.6, 35, 0.10),
    (0.4, 50, 0.05),
    (0.25, 100, 0.02),
    (0.12, 200, 0.00),
];

#[derive(Debug, Clone)]
pub struct NmapOptions {
    pub syn: bool,
    pub connect: bool,
    pub service: bool,
    pub os: bool,
    pub skip_discovery: bool,
    pub aggressive: bool,
    pub timing: u8,
    pub verbosity: u8,
    pub ports_text: String,
    pub ports: Vec<u16>,
    #[allow(dead_code)]
    pub originale: String,
    pub timeout: f64,
    pub max_thread: usize,
    pub pausa_host: f64,
    pub modalita: String,
    pub legacy: bool,
    pub recupera_senza_arp: bool,
}

impl Default for NmapOptions {
    fn default() -> Self {
        let mut o = Self {
            syn: false,
            connect: true,
            service: false,
            os: false,
            skip_discovery: false,
            aggressive: false,
            timing: 3,
            verbosity: 0,
            ports_text: String::new(),
            ports: Vec::new(),
            originale: String::new(),
            timeout: 0.4,
            max_thread: 50,
            pausa_host: 0.05,
            modalita: "vecchia".to_string(),
            legacy: true,
            recupera_senza_arp: true,
        };
        o.apply_timing();
        o
    }
}

#[allow(dead_code)]
fn is_hex_char(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// Converts "22,80,8000-8080" to a port list. Returns None if empty.
pub fn parse_port_spec(testo: &str) -> Option<Vec<u16>> {
    let testo = testo.trim();
    if testo.is_empty() {
        return None;
    }
    let basso = testo.to_ascii_lowercase();
    if basso == "all" || basso == "*" || basso == "1-65535" {
        return Some((1u16..=65535).collect());
    }
    let mut set = std::collections::BTreeSet::new();
    for token in testo.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((a, b)) = token.split_once('-') {
            if let (Ok(inizio), Ok(fine)) = (a.parse::<u32>(), b.parse::<u32>()) {
                if inizio >= 1 && inizio <= fine && fine <= 65535 {
                    for p in inizio..=fine {
                        set.insert(p as u16);
                    }
                }
            }
        } else if let Ok(p) = token.parse::<u32>() {
            if (1..=65535).contains(&p) {
                set.insert(p as u16);
            }
        }
    }
    if set.is_empty() {
        None
    } else {
        Some(set.into_iter().collect())
    }
}

/// Parses an Nmap-style options string.
pub fn parse_flags(testo: &str) -> NmapOptions {
    let mut opzioni = NmapOptions {
        originale: testo.trim().to_string(),
        ..Default::default()
    };

    // -p 1-1024 / -p1-1024 / -p=1-1024
    let tokens: Vec<&str> = testo.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i];
        if t == "-p" {
            if i + 1 < tokens.len() {
                opzioni.ports_text = tokens[i + 1].to_string();
                opzioni.ports = parse_port_spec(&opzioni.ports_text).unwrap_or_default();
                i += 1;
            }
        } else if let Some(rest) = t.strip_prefix("-p") {
            let rest = rest.trim_start_matches('=');
            if !rest.is_empty() {
                opzioni.ports_text = rest.to_string();
                opzioni.ports = parse_port_spec(rest).unwrap_or_default();
            }
        }
        i += 1;
    }

    // Scorre i flag tipo -sS, -sV, -O, -Pn, -A, -T4, -v, -vv
    for token in tokens {
        if let Some(rest) = token.strip_prefix('-') {
            if rest.is_empty() {
                continue;
            }
            match rest {
                "sS" => opzioni.syn = true,
                "sT" => opzioni.connect = true,
                "sV" => opzioni.service = true,
                "O" => opzioni.os = true,
                "Pn" => opzioni.skip_discovery = true,
                "A" => {
                    opzioni.aggressive = true;
                    opzioni.syn = true;
                    opzioni.service = true;
                    opzioni.os = true;
                }
                _ => {
                    if rest.len() == 2 && rest.starts_with('T') {
                        if let Ok(n) = rest[1..].parse::<u8>() {
                            if n <= 5 {
                                opzioni.timing = n;
                            }
                        }
                    } else if rest.chars().all(|c| c == 'v') {
                        opzioni.verbosity = opzioni
                            .verbosity
                            .saturating_add(rest.chars().count() as u8);
                    }
                }
            }
        }
    }

    if opzioni.syn {
        opzioni.connect = false;
    }
    opzioni.apply_timing();
    opzioni
}

impl NmapOptions {
    pub fn apply_timing(&mut self) {
        let (mut timeout, max_thread, pausa) = TIMING[self.timing.min(5) as usize];
        // -sS is simulated: a shorter timeout makes the check less noisy.
        if self.syn {
            timeout *= 0.7;
        }
        self.timeout = timeout;
        self.max_thread = max_thread;
        self.pausa_host = pausa;
    }

    /// Builds the complete options from the config and GUI.
    pub fn build(nmap_options: &str, porte: &str, modalita: &str) -> Self {
        let mut opzioni = parse_flags(nmap_options);
        let legacy = matches!(
            modalita.to_ascii_lowercase().as_str(),
            "vecchia" | "legacy" | "old" | "classica"
        );
        opzioni.modalita = if legacy { "vecchia" } else { "nuova" }.to_string();
        opzioni.legacy = legacy;

        let porte_campo = parse_port_spec(porte);
        if let Some(p) = porte_campo {
            opzioni.ports = p;
            opzioni.ports_text = porte.trim().to_string();
        } else if legacy && opzioni.ports.is_empty() {
            opzioni.ports = crate::scanner::PORTE_LEGACY_COMUNI.to_vec();
            opzioni.ports_text = "default (legacy)".to_string();
        } else if opzioni.ports.is_empty() {
            opzioni.ports = Vec::new();
        }

        if opzioni.aggressive {
            opzioni.service = true;
            opzioni.os = true;
        }
        opzioni.apply_timing();
        opzioni
    }

    pub fn timeout_dur(&self) -> Duration {
        Duration::from_secs_f64(self.timeout.max(0.05))
    }

    /// Nmap-style summary line for the activity log.
    pub fn descrizione(&self, language: Language) -> String {
        let mut parti = vec![
            format!(
                "{}:{}",
                language.text("mode", "modalità"),
                scan_mode_label(&self.modalita, language)
            ),
            if self.syn { "-sS" } else { "-sT" }.to_string(),
        ];
        if self.service {
            parti.push("-sV".to_string());
        }
        if self.os {
            parti.push("-O".to_string());
        }
        if self.skip_discovery {
            parti.push("-Pn".to_string());
        }
        if self.aggressive {
            parti.push("-A".to_string());
        }
        parti.push(format!("-T{}", self.timing));
        if self.verbosity > 0 {
            parti.push(format!("-{}", "v".repeat(self.verbosity as usize)));
        }
        if self.ports.len() > 20 {
            parti.push(format!(
                "-p {} {}",
                self.ports.len(),
                language.text("ports", "porte")
            ));
        } else if self.ports.is_empty() {
            parti.push(format!("-p {}", language.text("none", "nessuna")));
        } else {
            parti.push(format!(
                "-p {}",
                self.ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        parti.join(" ")
    }
}

pub fn servizio_noto(porta: u16) -> &'static str {
    match porta {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        110 => "pop3",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        1433 => "mssql",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5900 => "vnc",
        8080 => "http-proxy",
        _ => "unknown",
    }
}

/// Reads the initial banner from an open TCP service.
pub fn banner_grab(ip: &str, porta: u16, timeout: f64) -> String {
    let dur = Duration::from_secs_f64(timeout.max(0.1));
    let addr: SocketAddr = match format!("{}:{}", ip, porta).parse() {
        Ok(a) => a,
        Err(_) => return String::new(),
    };
    let mut s = match TcpStream::connect_timeout(&addr, dur) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    let _ = s.set_read_timeout(Some(dur));
    let _ = s.set_write_timeout(Some(dur));
    // Per i servizi web proviamo a stimolare una risposta.
    if matches!(porta, 80 | 8080 | 8000 | 8888 | 443) {
        let _ = s.write_all(b"HEAD / HTTP/1.0\r\nHost: ghostaudit\r\n\r\n");
    }
    let mut buf = [0u8; 512];
    let n = match s.read(&mut buf) {
        Ok(n) => n,
        Err(_) => 0,
    };
    let _ = s.shutdown(std::net::Shutdown::Both);
    if n == 0 {
        return String::new();
    }
    let testo = String::from_utf8_lossy(&buf[..n]);
    testo
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect()
}

/// Returns a "service version" string based on the port and banner.
pub fn guess_service(porta: u16, banner: &str) -> String {
    let nome = servizio_noto(porta);
    let mut versione = String::new();
    let basso = banner.to_ascii_lowercase();
    let firme: [(&str, &str); 6] = [
        ("openssh", "OpenSSH"),
        ("apache", "Apache"),
        ("nginx", "nginx"),
        ("iis", "IIS"),
        ("mysql", "MySQL"),
        ("microsoft-ds", "SMB"),
    ];
    for (motivo, etichetta) in firme {
        if let Some(pos) = basso.find(motivo) {
            versione = etichetta.to_string();
            let resto = &banner[pos + motivo.len()..];
            let num: String = resto
                .trim_start_matches(|c: char| c == '_' || c == '/' || c == ' ' || c == '-')
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if !num.is_empty() {
                versione.push(' ');
                versione.push_str(&num);
            }
            break;
        }
    }
    if versione.is_empty() && !banner.trim().is_empty() {
        let pulito = banner.split_whitespace().collect::<Vec<_>>().join(" ");
        if pulito.len() < 60 {
            versione = pulito;
        }
    }
    if versione.is_empty() {
        nome.to_string()
    } else {
        format!("{} {}", nome, versione)
    }
}

/// Collects services into a port-to-description map.
pub fn servizi_da_banner(
    ip: &str,
    porte: &[u16],
    timeout: f64,
    stop: &std::sync::atomic::AtomicBool,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for &porta in porte {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let banner = banner_grab(ip, porta, timeout);
        map.insert(porta.to_string(), guess_service(porta, &banner));
    }
    map
}

fn hostname_fritz(nome: &str) -> bool {
    let n = nome.trim().trim_end_matches('.').to_ascii_lowercase();
    if n == "fritz" {
        return true;
    }
    // Solo nomi che iniziano letteralmente con "fritz." (es. fritz.local):
    // NON considerare i classici suffissi di rete FritzBox come
    // "none.fritz.box" o "lgwebostv.fritz.box": li classificherebbe tutti
    // come FritzOS anche se sono TV, Amazon, Nintendo, ecc.
    n.starts_with("fritz.") && n != "fritz.box" && !n.ends_with(".fritz.box")
}

fn hostname_s21(nome: &str) -> bool {
    nome.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token.eq_ignore_ascii_case("s21"))
}

/// Stima il sistema operativo combinando TTL, vendor, hostname, porte e servizi.
///
/// Priorita': vendor MAC (AVM/FRITZ) -> fingerprint specifici (webOS, Amazon,
/// Nintendo) -> altri vendor/hostname -> servizi/TTL -> fallback.
pub fn stima_os(
    ttl: Option<u8>,
    produttore: &str,
    hostname: &str,
    porte: &[u16],
    servizi: &BTreeMap<String, String>,
) -> String {
    let venditore = produttore.to_ascii_lowercase();
    let nome = hostname.to_ascii_lowercase();
    let servizi_txt = servizi
        .values()
        .map(|v| v.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let con_ttl = |base: &str| -> String {
        match ttl {
            Some(t) => format!("{} (TTL {})", base, t),
            None => base.to_string(),
        }
    };

    // Il vendor MAC e' il segnale piu' forte per una FritzBox.
    if venditore.contains("avm") || venditore.contains("fritz") {
        return con_ttl("FritzOS (Linux embedded)");
    }
    // Fingerprint specifici prima del fallback sul nome host: una TV LG,
    // un dispositivo Amazon o un Nintendo con nome *.fritz.box non deve
    // diventare FritzOS.
    if nome.contains("webos") || venditore.contains("gaoshengda") || nome.contains("lg web") {
        return con_ttl("webOS (LG TV)");
    }
    if venditore.contains("amazon") {
        return con_ttl("FireOS / Amazon Linux");
    }
    if venditore.contains("nintendo") {
        return con_ttl("Nintendo OS");
    }
    // Fallback solo con nome esattamente "fritz" o che inizia con "fritz."
    // (escludendo i suffissi .fritz.box).
    if hostname_fritz(&nome) {
        return con_ttl("FritzOS (Linux embedded)");
    }
    if venditore.contains("synology") || nome.contains("synology") {
        return con_ttl("Synology DSM (Linux)");
    }
    if venditore.contains("qnap") || nome.contains("qnap") {
        return con_ttl("QNAP QTS (Linux)");
    }
    if venditore.contains("raspberry") {
        return con_ttl("Linux (Raspberry Pi)");
    }
    if venditore.contains("apple")
        || ["iphone", "ipad", "macbook", "imac"]
            .iter()
            .any(|n| nome.contains(n))
    {
        return con_ttl("macOS / iOS");
    }
    if venditore.contains("vmware") || venditore.contains("virtualbox") {
            return con_ttl("Virtual machine");
    }
    if venditore.contains("cisco") {
        return con_ttl("Cisco IOS");
    }
    if venditore.contains("philips") || nome.contains("hue") || venditore.contains("hue") {
        return con_ttl("Philips Hue OS (Linux)");
    }
    if venditore.contains("samsung") {
        return con_ttl("Tizen / Android (Samsung)");
    }
    // Hostnames can be renamed, so treat "S21" as an unverified hint only.
    // Keep this below the vendor check so a confirmed Samsung OUI wins.
    if hostname_s21(&nome) {
        return "Possible Samsung Galaxy S21 / Android (unverified hostname guess)".to_string();
    }
    if venditore.contains("xiaomi") || nome.contains("miui") {
        return con_ttl("MIUI / Linux (Xiaomi)");
    }
    if nome.contains("roku") {
        return con_ttl("Roku OS");
    }
    if nome.contains("chromecast") || nome.contains("googlecast") {
        return con_ttl("ChromeOS / Cast OS");
    }
    if nome.contains("android") {
        return con_ttl("Android (Linux)");
    }

    // Fingerprint da servizi / porte
    if porte.contains(&3389) {
        return con_ttl("Windows (RDP)");
    }
    if servizi_txt.contains("microsoft-ds") || (porte.contains(&445) && !nome.is_empty()) {
        return con_ttl("Windows / Samba");
    }
    if porte.contains(&22) && servizi_txt.contains("openssh") {
        return con_ttl("Linux/Unix (OpenSSH)");
    }
    if servizi_txt.contains("apache")
        || servizi_txt.contains("nginx")
        || servizi_txt.contains("iis")
    {
        return con_ttl("Linux/Unix (web server)");
    }

    if let Some(t) = ttl {
        if t <= 64 {
            return format!("Linux/Unix (TTL {})", t);
        }
        if t <= 128 {
            return format!("Windows (TTL {})", t);
        }
        return con_ttl("Network device");
    }
    "sconosciuto".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    #[test]
    fn suffisso_fritz_box_non_classifica_come_fritzos() {
        let so = stima_os(None, "", "none.fritz.box", &[], &map());
        assert!(!so.contains("FritzOS"), "{}", so);
        let so = stima_os(None, "", "lgwebostv.fritz.box", &[], &map());
        assert!(!so.contains("FritzOS"), "{}", so);
    }

    #[test]
    fn hostname_fritz_esatto_o_prefisso() {
        assert_eq!(
            stima_os(None, "", "fritz", &[], &map()),
            "FritzOS (Linux embedded)"
        );
        assert_eq!(
            stima_os(None, "", "fritz.local", &[], &map()),
            "FritzOS (Linux embedded)"
        );
        assert!(!hostname_fritz("fritz.box"));
        assert!(!hostname_fritz("none.fritz.box"));
    }

    #[test]
    fn vendor_e_fingerprint_specifici_hanno_priorita() {
        let so = stima_os(None, "AVM Audiovisuelles", "lgwebostv.fritz.box", &[], &map());
        assert!(so.contains("FritzOS"), "{}", so);
        let so = stima_os(None, "Hui Zhou Gaoshengda", "LGwebOSTV", &[], &map());
        assert!(so.contains("webOS"), "{}", so);
        let so = stima_os(None, "Amazon Technologies", "none.fritz.box", &[], &map());
        assert!(so.contains("Amazon"), "{}", so);
        let so = stima_os(None, "Nintendo Co.,Ltd", "nintendo.fritz.box", &[], &map());
        assert!(so.contains("Nintendo"), "{}", so);
    }

    #[test]
    fn s21_hostname_is_an_unverified_hint_and_not_a_substring_match() {
        assert_eq!(
            stima_os(
                None,
                "MAC locale / randomizzato",
                "S21-di-Arianna",
                &[],
                &map()
            ),
            "Possible Samsung Galaxy S21 / Android (unverified hostname guess)"
        );
        assert_eq!(stima_os(None, "", "s210-laptop", &[], &map()), "sconosciuto");
        assert_eq!(
            stima_os(None, "Samsung Electronics", "S21-phone", &[], &map()),
            "Tizen / Android (Samsung)"
        );
    }
}
