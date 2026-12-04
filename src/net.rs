//! Network utilities: CIDR, ARP, ping, TCP, and system commands.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Runs a command without opening a console window (GUI mode).
pub fn run_cmd(args: &[&str]) -> (i32, String) {
    let mut cmd = Command::new(args[0]);
    cmd.args(&args[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            (out.status.code().unwrap_or(-1), stdout)
        }
        Err(_) => (-1, String::new()),
    }
}

// ─── CIDR / rete ────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct TargetNet {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub ip_local: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
}

fn mask_da_prefisso(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

impl TargetNet {
    pub fn parse(testo: &str, ip_local: Option<Ipv4Addr>) -> Result<Self, String> {
        let testo = testo.trim();
        if testo.is_empty() {
            return Err("The network range is empty.".to_string());
        }
        let (ip_str, prefix) = if let Some((ip, p)) = testo.split_once('/') {
            let prefix = p
                .trim()
                .parse::<u8>()
                .map_err(|_| format!("Invalid network prefix: {}", p))?;
            (ip.trim().to_string(), prefix)
        } else {
            let ip: Ipv4Addr = testo
                .parse()
                .map_err(|_| format!("Invalid IP address: {}", testo))?;
            let ottetti = ip.octets();
            // IP singolo con ultimo ottetto != 0 -> /32, altrimenti /24
            if ottetti[3] == 0 {
                (testo.to_string(), 24)
            } else {
                (testo.to_string(), 32)
            }
        };
        if prefix > 32 {
            return Err(format!("Network prefix is out of range: /{}", prefix));
        }
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("Invalid IP address: {}", ip_str))?;
        let mask = mask_da_prefisso(prefix);
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self {
            network,
            prefix,
            ip_local,
            gateway: None,
        })
    }

    #[allow(dead_code)]
    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask_da_prefisso(self.prefix))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !mask_da_prefisso(self.prefix))
    }

    pub fn num_addresses(&self) -> u64 {
        1u64 << (32 - self.prefix.min(32))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = mask_da_prefisso(self.prefix);
        (u32::from(ip) & mask) == u32::from(self.network)
    }

    pub fn is_single(&self) -> bool {
        self.prefix >= 31
    }

    pub fn is_loopback_target(&self) -> bool {
        self.network.is_loopback()
    }

    /// Host scansionabili, esclusi network/broadcast. Cap di sicurezza a 65536.
    pub fn candidates(&self) -> Vec<Ipv4Addr> {
        let totale = self.num_addresses();
        if self.prefix >= 31 {
            let n = u32::from(self.network);
            if self.prefix == 32 {
                return vec![self.network];
            }
            return vec![Ipv4Addr::from(n), Ipv4Addr::from(n + 1)];
        }
        let start = u32::from(self.network) + 1;
        let end = u32::from(self.broadcast());
        let count = totale.saturating_sub(2).min(65536);
        (0..count)
            .map(|i| Ipv4Addr::from(start.wrapping_add(i as u32)))
            .filter(|ip| u32::from(*ip) < end)
            .collect()
    }

    pub fn descrizione(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }
}

/// Rileva l'IP locale senza inviare traffico (UDP connect).
pub fn ip_default() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

/// Rileva IP e maschera reale da ipconfig /all (Windows).
pub fn rete_locale() -> Option<(TargetNet, Ipv4Addr)> {
    let ip = ip_default()?;
    let (_, out) = run_cmd(&["ipconfig", "/all"]);
    let righe: Vec<&str> = out.lines().collect();
    for (i, riga) in righe.iter().enumerate() {
        if !riga.contains(&ip.to_string()) {
            continue;
        }
        for successiva in righe[i..std::cmp::min(i + 14, righe.len())].iter() {
            for (etichetta, valore) in [
                ("Subnet Mask", ":"),
                ("Maschera subnet", ":"),
                ("Maschera di subnet", ":"),
            ] {
                if successiva.to_ascii_lowercase().contains(&etichetta.to_ascii_lowercase()) {
                    if let Some(pos) = successiva.find(valore) {
                        let testo = successiva[pos + 1..].trim();
                        if let Ok(mask) = testo.parse::<Ipv4Addr>() {
                            let mask_u = u32::from(mask);
                            let prefix = mask_u.count_ones() as u8;
                            if let Ok(mut net) =
                                TargetNet::parse(&format!("{}/{}", ip, prefix), Some(ip))
                            {
                                net.gateway = gateway_default();
                                return Some((net, ip));
                            }
                        }
                    }
                }
            }
        }
    }
    // fallback /24
    let ottetti = ip.octets();
    let rete = format!("{}.{}.{}.0/24", ottetti[0], ottetti[1], ottetti[2]);
    let mut net = TargetNet::parse(&rete, Some(ip)).ok()?;
    net.gateway = gateway_default();
    Some((net, ip))
}

/// IP del router: serve a distinguere un vero ping da un proxy-ICMP.
pub fn gateway_default() -> Option<Ipv4Addr> {
    let (_, out) = run_cmd(&["route", "print", "0.0.0.0"]);
    for riga in out.lines() {
        let parti: Vec<&str> = riga.split_whitespace().collect();
        if parti.len() >= 3 && parti[0] == "0.0.0.0" && parti[1] == "0.0.0.0" {
            if let Ok(ip) = parti[2].parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    let (_, out) = run_cmd(&["ipconfig"]);
    let mut prossimo = false;
    for riga in out.lines() {
        let basso = riga.to_ascii_lowercase();
        if basso.contains("gateway") {
            if let Some(pos) = riga.find(':') {
                if let Ok(ip) = riga[pos + 1..].trim().parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
            prossimo = true;
        } else if prossimo {
            let t = riga.trim();
            if let Ok(ip) = t.parse::<Ipv4Addr>() {
                return Some(ip);
            }
            prossimo = false;
        }
    }
    None
}

/// Server DNS configurati (per query PTR dirette).
pub fn dns_servers(gateway: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut server: Vec<Ipv4Addr> = Vec::new();
    let (_, out) = run_cmd(&["ipconfig", "/all"]);
    let mut in_dns = false;
    for riga in out.lines() {
        let basso = riga.to_ascii_lowercase();
        if basso.contains("dns server") || basso.contains("server dns") {
            in_dns = true;
            if let Some(pos) = riga.find(':') {
                if let Ok(ip) = riga[pos + 1..].trim().parse::<Ipv4Addr>() {
                    server.push(ip);
                }
            }
            continue;
        }
        if in_dns {
            let t = riga.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(ip) = t.parse::<Ipv4Addr>() {
                server.push(ip);
                continue;
            }
            in_dns = false;
        }
    }
    if let Some(g) = gateway {
        if !server.contains(&g) {
            server.push(g);
        }
    }
    for fb in ["1.1.1.1", "8.8.8.8"] {
        if let Ok(ip) = fb.parse::<Ipv4Addr>() {
            if !server.contains(&ip) {
                server.push(ip);
            }
        }
    }
    server.truncate(4);
    server
}

// ─── MAC / ARP ──────────────────────────────────────────────────────

pub fn normalizza_mac(testo: &str) -> Option<String> {
    for token in testo.split_whitespace() {
        let t = token.trim_matches(|c| c == '(' || c == ')' || c == ',' || c == ';');
        if t.len() != 17 {
            continue;
        }
        let chars: Vec<char> = t.chars().collect();
        let separatore = chars[2];
        if separatore != ':' && separatore != '-' {
            continue;
        }
        let mut valido = true;
        for (i, c) in chars.iter().enumerate() {
            if i == 2 || i == 5 || i == 8 || i == 11 || i == 14 {
                if *c != separatore {
                    valido = false;
                    break;
                }
            } else if !c.is_ascii_hexdigit() {
                valido = false;
                break;
            }
        }
        if valido {
            return Some(t.replace('-', ":").to_ascii_lowercase());
        }
    }
    None
}

pub fn mac_valido(mac: &str) -> bool {
    if mac.is_empty() || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return false;
    }
    let primo = match u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if primo & 1 != 0 {
        return false; // multicast
    }
    if mac.starts_with("01:00:5e") || mac.starts_with("33:33") {
        return false;
    }
    true
}

pub fn leggi_tabella_arp(net: Option<&TargetNet>) -> HashMap<Ipv4Addr, String> {
    let (_, out) = run_cmd(&["arp", "-a"]);
    let mut risultati = HashMap::new();
    for riga in out.lines() {
        let mac = match normalizza_mac(riga) {
            Some(m) if mac_valido(&m) => m,
            _ => continue,
        };
        for token in riga.split_whitespace() {
            let t = token.trim_matches(|c| c == '(' || c == ')');
            if let Ok(ip) = t.parse::<Ipv4Addr>() {
                if ip.is_multicast() || ip.is_unspecified() {
                    continue;
                }
                if let Some(n) = net {
                    if !n.contains(ip) || ip == n.network || ip == n.broadcast() {
                        continue;
                    }
                }
                risultati.insert(ip, mac.clone());
                break;
            }
        }
    }
    risultati
}

pub fn arp_mac_singolo(ip: Ipv4Addr) -> Option<String> {
    let (_, out) = run_cmd(&["arp", "-a", &ip.to_string()]);
    let mac = normalizza_mac(&out)?;
    if mac_valido(&mac) {
        Some(mac)
    } else {
        None
    }
}

/// MAC dell'adattatore che possiede l'IP locale (per includere questo PC).
pub fn mac_locale(ip: Ipv4Addr) -> Option<String> {
    let (_, out) = run_cmd(&["ipconfig", "/all"]);
    let righe: Vec<&str> = out.lines().collect();
    for (i, riga) in righe.iter().enumerate() {
        if !riga.contains(&ip.to_string()) {
            continue;
        }
        let start = i.saturating_sub(14);
        let end = std::cmp::min(i + 14, righe.len());
        for vicina in &righe[start..end] {
            if let Some(mac) = normalizza_mac(vicina) {
                if mac_valido(&mac) {
                    return Some(mac);
                }
            }
        }
    }
    None
}

// ─── Probe TCP ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EsitoTcp {
    Open,
    Up,
    Nessuno,
}

pub fn esito_tcp(ip: Ipv4Addr, porta: u16, timeout: Duration) -> EsitoTcp {
    let addr = SocketAddr::new(IpAddr::V4(ip), porta);
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => {
            let _ = s.shutdown(std::net::Shutdown::Both);
            EsitoTcp::Open
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => EsitoTcp::Up,
        Err(_) => EsitoTcp::Nessuno,
    }
}

pub fn sonda_tcp(ip: Ipv4Addr, porte: &[u16], timeout: Duration, stop: &AtomicBool) -> EsitoTcp {
    let mut risposta = EsitoTcp::Nessuno;
    for &porta in porte {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match esito_tcp(ip, porta, timeout) {
            EsitoTcp::Open => return EsitoTcp::Open,
            EsitoTcp::Up => risposta = EsitoTcp::Up,
            EsitoTcp::Nessuno => {}
        }
    }
    risposta
}

pub fn scansiona_porte(
    ip: Ipv4Addr,
    porte: &[u16],
    timeout: Duration,
    max_thread: usize,
    stop: &AtomicBool,
) -> Vec<u16> {
    if porte.is_empty() {
        return Vec::new();
    }
    let risultati = parallel_map(porte, max_thread, |&porta| {
        if stop.load(Ordering::Relaxed) {
            None
        } else if esito_tcp(ip, porta, timeout) == EsitoTcp::Open {
            Some(porta)
        } else {
            None
        }
    });
    let mut aperte: Vec<u16> = risultati.into_iter().flatten().collect();
    aperte.sort_unstable();
    aperte
}

// ─── Ping / TTL ─────────────────────────────────────────────────────

/// Restituisce Some(ttl) se l'host risponde; il TTL puo' essere assente.
pub fn ping_host(ip: Ipv4Addr, timeout_ms: u32) -> Option<Option<u8>> {
    let (rc, out) = run_cmd(&[
        "ping",
        "-n",
        "1",
        "-w",
        &timeout_ms.to_string(),
        &ip.to_string(),
    ]);
    if rc != 0 {
        return None;
    }
    let basso = out.to_ascii_lowercase();
    if let Some(pos) = basso.find("ttl=") {
        let cifre: String = out[pos + 4..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(t) = cifre.parse::<u8>() {
            return Some(Some(t));
        }
    }
    Some(None)
}

// ─── Parallelismo ───────────────────────────────────────────────────

/// Esegue `f` sugli item con un pool di thread; preserva l'ordine.
pub fn parallel_map<T, R, F>(items: &[T], workers: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    if items.is_empty() {
        return Vec::new();
    }
    let workers = workers.clamp(1, items.len());
    let indice = AtomicUsize::new(0);
    let risultati: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = indice.fetch_add(1, Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                let r = f(&items[i]);
                if let Ok(mut guard) = risultati.lock() {
                    guard.push((i, r));
                }
            });
        }
    });
    let mut v = risultati.into_inner().unwrap_or_default();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

#[allow(dead_code)]
fn _unused(_: VecDeque<u8>) {}
