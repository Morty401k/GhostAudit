//! Hostname da 4 sorgenti in parallelo: DNS inverso, NBNS, LLMNR, mDNS.
//! Include anche la scoperta passiva (mDNS/SSDP/NBNS).

use crate::net::{parallel_map, run_cmd, TargetNet};
use std::collections::HashMap;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn transaction_id() -> u16 {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1234);
    ((n ^ (std::process::id())) & 0xFFFF) as u16
}

fn qname(nome: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for parte in nome.split('.') {
        if parte.is_empty() {
            continue;
        }
        let p = parte.as_bytes();
        let len = p.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&p[..len]);
    }
    out.push(0);
    out
}

fn build_query_multi(nomi: &[&str], tipo: u16) -> Vec<u8> {
    let tid = transaction_id();
    let mut out = Vec::new();
    out.extend_from_slice(&tid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    out.extend_from_slice(&(nomi.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for nome in nomi {
        out.extend_from_slice(&qname(nome));
        out.extend_from_slice(&tipo.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
    }
    out
}

fn build_query(nome: &str, tipo: u16) -> Vec<u8> {
    build_query_multi(&[nome], tipo)
}

/// Decodifica un nome DNS con compressione; restituisce (nome, nuovo_offset).
fn leggi_nome(data: &[u8], offset: usize) -> (String, usize) {
    let mut etichette: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut salto: Option<usize> = None;
    let mut rimandi = 0;
    while pos < data.len() {
        let lunghezza = data[pos] as usize;
        if lunghezza == 0 {
            pos += 1;
            break;
        }
        if lunghezza & 0xC0 == 0xC0 {
            if pos + 1 >= data.len() {
                break;
            }
            let puntatore = ((lunghezza & 0x3F) << 8) | data[pos + 1] as usize;
            pos += 2;
            if salto.is_none() {
                salto = Some(pos);
            }
            pos = puntatore;
            rimandi += 1;
            if rimandi > 10 {
                break;
            }
            continue;
        }
        if lunghezza > 63 || pos + 1 + lunghezza > data.len() {
            break;
        }
        let testo = String::from_utf8_lossy(&data[pos + 1..pos + 1 + lunghezza]).to_string();
        etichette.push(testo);
        pos += 1 + lunghezza;
    }
    (etichette.join("."), salto.unwrap_or(pos))
}

/// Estrae il primo nome PTR da una risposta DNS.
pub fn estrai_ptr(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let domande = u16::from_be_bytes([data[4], data[5]]) as usize;
    let risposte = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut off = 12;
    for _ in 0..domande {
        let (_, nuovo) = leggi_nome(data, off);
        off = nuovo + 4;
        if off > data.len() {
            return None;
        }
    }
    for _ in 0..risposte {
        if off >= data.len() {
            break;
        }
        let (_, nuovo) = leggi_nome(data, off);
        off = nuovo;
        if off + 10 > data.len() {
            break;
        }
        let tipo = u16::from_be_bytes([data[off], data[off + 1]]);
        let rdl = u16::from_be_bytes([data[off + 8], data[off + 9]]) as usize;
        off += 10;
        if off + rdl > data.len() {
            break;
        }
        if tipo == 12 && rdl > 0 {
            let (nome, _) = leggi_nome(data, off);
            if !nome.is_empty() {
                return Some(nome);
            }
        }
        off += rdl;
    }
    None
}

/// Estrae gli IP (record A) da una risposta DNS/mDNS.
pub fn estrai_a(data: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if data.len() < 12 {
        return out;
    }
    let domande = u16::from_be_bytes([data[4], data[5]]) as usize;
    let risposte = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut off = 12;
    for _ in 0..domande {
        let (_, nuovo) = leggi_nome(data, off);
        off = nuovo + 4;
        if off > data.len() {
            return out;
        }
    }
    for _ in 0..risposte {
        if off >= data.len() {
            break;
        }
        let (_, nuovo) = leggi_nome(data, off);
        off = nuovo;
        if off + 10 > data.len() {
            break;
        }
        let tipo = u16::from_be_bytes([data[off], data[off + 1]]);
        let rdl = u16::from_be_bytes([data[off + 8], data[off + 9]]) as usize;
        off += 10;
        if off + rdl > data.len() {
            break;
        }
        if tipo == 1 && rdl == 4 {
            out.push(Ipv4Addr::new(
                data[off],
                data[off + 1],
                data[off + 2],
                data[off + 3],
            ));
        }
        off += rdl;
    }
    out
}

fn query_udp(server: (Ipv4Addr, u16), pacchetto: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(timeout)).ok()?;
    s.send_to(pacchetto, SocketAddr::from(server)).ok()?;
    let mut buf = [0u8; 4096];
    match s.recv_from(&mut buf) {
        Ok((n, _)) => Some(buf[..n].to_vec()),
        Err(_) => None,
    }
}

fn dns_inverso(ip: Ipv4Addr, servers: &[Ipv4Addr], timeout: Duration) -> Option<String> {
    if ip.is_loopback() {
        return Some("localhost".to_string());
    }
    let invertito = format!(
        "{}.in-addr.arpa",
        ip.octets()
            .iter()
            .rev()
            .map(|o| o.to_string())
            .collect::<Vec<_>>()
            .join(".")
    );
    let pacchetto = build_query(&invertito, 12);
    for server in servers {
        let per_server = Duration::from_secs_f64(
            (timeout.as_secs_f64() / servers.len().max(1) as f64).max(0.2),
        );
        if let Some(dati) = query_udp((*server, 53), &pacchetto, per_server) {
            if let Some(nome) = estrai_ptr(&dati) {
                return Some(nome);
            }
        }
    }
    None
}

fn nslookup_inverso(ip: Ipv4Addr) -> Option<String> {
    let (rc, out) = run_cmd(&["nslookup", &ip.to_string()]);
    if rc != 0 {
        return None;
    }
    for riga in out.lines() {
        let t = riga.trim();
        let basso = t.to_ascii_lowercase();
        if basso.starts_with("name:") || basso.starts_with("nome:") {
            let nome = t.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            if !nome.is_empty() {
                return Some(nome.trim_end_matches('.').to_string());
            }
        }
    }
    None
}

/// NBNS node status: funziona con Windows/NAS/printer anche senza DNS.
fn nbns_status(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let tid = transaction_id();
    let mut pacchetto = Vec::new();
    pacchetto.extend_from_slice(&tid.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.extend_from_slice(&1u16.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.push(0x20);
    let mut nome = [b' '; 15];
    nome[0] = b'*';
    pacchetto.extend_from_slice(&nome);
    pacchetto.push(0x00);
    pacchetto.extend_from_slice(&0x0021u16.to_be_bytes());
    pacchetto.extend_from_slice(&1u16.to_be_bytes());

    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(timeout)).ok()?;
    s.send_to(&pacchetto, SocketAddr::from((ip, 137))).ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = s.recv_from(&mut buf).ok()?;
    let dati = &buf[..n];
    let mut i = 0;
    while i + 33 <= dati.len() {
        if dati[i] == 0x20 {
            let blocco = &dati[i + 1..i + 33];
            if blocco.iter().all(|c| (0x41..=0x50).contains(c)) {
                let mut caratteri = Vec::new();
                for k in (0..32).step_by(2) {
                    let c = ((blocco[k] - 0x41) << 4) | (blocco[k + 1] - 0x41);
                    caratteri.push(c);
                }
                let nome: String = caratteri
                    .into_iter()
                    .filter(|c| (32..127).contains(c))
                    .map(|c| c as char)
                    .collect();
                let nome = nome.trim().to_string();
                if !nome.is_empty() && nome != "*" && nome != "__MSBROWSE__" {
                    return Some(nome);
                }
            }
            i += 33;
        } else {
            i += 1;
        }
    }
    None
}

/// LLMNR (5355) o mDNS (5353): risoluzione inversa sul LAN.
fn multicast_inverso(
    ip: Ipv4Addr,
    porta: u16,
    destinazione: Ipv4Addr,
    timeout: Duration,
) -> Option<String> {
    let invertito = format!(
        "{}.in-addr.arpa",
        ip.octets()
            .iter()
            .rev()
            .map(|o| o.to_string())
            .collect::<Vec<_>>()
            .join(".")
    );
    let pacchetto = build_query(&invertito, 12);
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_millis(200))).ok()?;
    s.send_to(&pacchetto, SocketAddr::from((destinazione, porta)))
        .ok()?;
    let fine = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    while Instant::now() < fine {
        if let Ok((n, _)) = s.recv_from(&mut buf) {
            if let Some(nome) = estrai_ptr(&buf[..n]) {
                return Some(nome);
            }
        }
    }
    None
}

pub fn pulisci_hostname(nome: Option<String>) -> Option<String> {
    let nome = nome?;
    let mut testo = nome.trim().trim_matches('.').to_string();
    if testo.is_empty() {
        return None;
    }
    if testo.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    let basso = testo.to_ascii_lowercase();
    if ["sconosciuto", "unknown", "localhost", "in-addr.arpa"].contains(&basso.as_str()) {
        return None;
    }
    if basso.ends_with(".in-addr.arpa") {
        return None;
    }
    if [".local", ".lan", ".box", ".home", ".internal"]
        .iter()
        .any(|s| basso.ends_with(s))
    {
        testo = testo.split('.').next().unwrap_or(&testo).to_string();
    }
    let testo: String = testo.chars().take(64).collect();
    if testo.is_empty() {
        None
    } else {
        Some(testo)
    }
}

/// Prova 4 metodi in parallelo e restituisce (nome, metodo).
pub fn risolvi_hostname(
    ip: Ipv4Addr,
    dns: &[Ipv4Addr],
    timeout: f64,
    stop: &std::sync::atomic::AtomicBool,
) -> (String, String) {
    let dur = Duration::from_secs_f64(timeout.max(0.15));
    let metodi = ["DNS", "NBNS", "LLMNR", "mDNS"];
    let risultati = parallel_map(&metodi, 4, |metodo| {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let esito = match *metodo {
            "DNS" => dns_inverso(ip, dns, dur).or_else(|| nslookup_inverso(ip)),
            "NBNS" => nbns_status(ip, dur),
            "LLMNR" => multicast_inverso(ip, 5355, Ipv4Addr::new(224, 0, 0, 252), dur),
            "mDNS" => multicast_inverso(ip, 5353, Ipv4Addr::new(224, 0, 0, 251), dur),
            _ => None,
        };
        pulisci_hostname(esito).map(|n| (n, metodo.to_string()))
    });
    for r in risultati.into_iter().flatten() {
        return r;
    }
    ("sconosciuto".to_string(), String::new())
}

// ─── Scoperta passiva ───────────────────────────────────────────────

pub fn scopri_ssdp(timeout: Duration) -> Vec<Ipv4Addr> {
    let mut trovati = Vec::new();
    let messaggio = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n\r\n"
    );
    let s = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return trovati,
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    if s.send_to(
        messaggio.as_bytes(),
        SocketAddr::from((Ipv4Addr::new(239, 255, 255, 250), 1900)),
    )
    .is_err()
    {
        return trovati;
    }
    let fine = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    while Instant::now() < fine {
        if let Ok((n, _)) = s.recv_from(&mut buf) {
            let testo = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            for riga in testo.lines() {
                if let Some(pos) = riga.find("location:") {
                    let resto = riga[pos + 9..].trim();
                    let senza = resto
                        .trim_start_matches("http://")
                        .trim_start_matches("https://");
                    let host = senza.split('/').next().unwrap_or("");
                    let host = host.split(':').next().unwrap_or("");
                    if let Ok(ip) = host.parse::<Ipv4Addr>() {
                        if !trovati.contains(&ip) {
                            trovati.push(ip);
                        }
                    }
                }
            }
        }
    }
    trovati
}

pub fn scopri_mdns(timeout: Duration) -> Vec<Ipv4Addr> {
    let mut trovati = Vec::new();
    let servizi = [
        "_services._dns-sd._udp.local",
        "_http._tcp.local",
        "_ipp._tcp.local",
        "_smb._tcp.local",
        "_ssh._tcp.local",
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_googlecast._tcp.local",
        "_xbmc._tcp.local",
    ];
    let pacchetto = build_query_multi(&servizi, 12);
    let s = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return trovati,
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    if s.send_to(
        &pacchetto,
        SocketAddr::from((Ipv4Addr::new(224, 0, 0, 251), 5353)),
    )
    .is_err()
    {
        return trovati;
    }
    let fine = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    while Instant::now() < fine {
        if let Ok((n, _)) = s.recv_from(&mut buf) {
            for ip in estrai_a(&buf[..n]) {
                if !trovati.contains(&ip) {
                    trovati.push(ip);
                }
            }
        }
    }
    trovati
}

pub fn scopri_nbns(timeout: Duration) -> Vec<Ipv4Addr> {
    let mut trovati = Vec::new();
    let tid = transaction_id();
    let mut pacchetto = Vec::new();
    pacchetto.extend_from_slice(&tid.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.extend_from_slice(&1u16.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.extend_from_slice(&0u16.to_be_bytes());
    pacchetto.push(0x20);
    let mut nome = [b' '; 15];
    nome[0] = b'*';
    pacchetto.extend_from_slice(&nome);
    pacchetto.push(0x00);
    pacchetto.extend_from_slice(&0x0021u16.to_be_bytes());
    pacchetto.extend_from_slice(&1u16.to_be_bytes());

    let s = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return trovati,
    };
    let _ = s.set_broadcast(true);
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    if s.send_to(&pacchetto, SocketAddr::from((Ipv4Addr::BROADCAST, 137)))
        .is_err()
    {
        return trovati;
    }
    let fine = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    while Instant::now() < fine {
        if let Ok((_, indirizzo)) = s.recv_from(&mut buf) {
            if let std::net::IpAddr::V4(ip) = indirizzo.ip() {
                if !trovati.contains(&ip) {
                    trovati.push(ip);
                }
            }
        }
    }
    trovati
}

/// Unisce le sorgenti multicast e restituisce {ip: metodo}.
pub fn scopri_passivi(net: &TargetNet, timeout: Duration) -> HashMap<Ipv4Addr, String> {
    let dur = timeout;
    let nomi = ["mDNS", "SSDP", "NBNS"];
    let risultati = parallel_map(&nomi, 3, |nome| match *nome {
        "mDNS" => scopri_mdns(dur),
        "SSDP" => scopri_ssdp(dur),
        _ => scopri_nbns(dur),
    });
    let mut mappa = HashMap::new();
    for (i, lista) in risultati.into_iter().enumerate() {
        let nome = nomi[i];
        for ip in lista {
            if ip.is_multicast() || ip.is_unspecified() {
                continue;
            }
            if !net.contains(ip) || ip == net.network || ip == net.broadcast() {
                continue;
            }
            mappa.entry(ip).or_insert_with(|| nome.to_string());
        }
    }
    mappa
}

#[allow(dead_code)]
fn _leggi(_: &mut dyn Read) {}
