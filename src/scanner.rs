//! Network scanner supporting legacy (default) and modern modes.

use crate::hostname;
use crate::localization::{display_value, Language};
use crate::logger::Logger;
use crate::net::{
    self, arp_mac_singolo, leggi_tabella_arp, parallel_map, ping_host, scansiona_porte,
    sonda_tcp, EsitoTcp, TargetNet,
};
use crate::nmap_options::{self, NmapOptions};
use crate::oui::produttore_da_mac;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// Legacy mode: same ports as the previous scanner.
pub const PORTE_LEGACY_COMUNI: [u16; 9] = [21, 22, 23, 80, 139, 443, 445, 3389, 8080];
pub const PORTE_LEGACY_DISCOVERY: [u16; 5] = [80, 443, 22, 445, 8080];
pub const PORTE_PROBE: [u16; 7] = [135, 139, 445, 80, 443, 22, 8080];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub ip: String,
    pub hostname: String,
    pub mac: String,
    pub produttore: String,
    pub porte_aperte: Vec<u16>,
    pub servizi: BTreeMap<String, String>,
    pub so: String,
    pub ttl: Option<u8>,
    pub metodo_hostname: String,
    pub fonte: String,
    pub confermato: bool,
    pub stato: String,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub dispositivi: usize,
    pub con_mac: usize,
    pub con_hostname: usize,
    pub con_produttore: usize,
    pub secondi: f64,
    pub indirizzi_scansionati: u64,
}

pub type ProgressFn<'a> = &'a dyn Fn(&str, u8);

struct AnalisiInput<'a> {
    ip: Ipv4Addr,
    arp: &'a HashMap<Ipv4Addr, String>,
    ttl: Option<u8>,
    opzioni: &'a NmapOptions,
    metodo: &'a str,
    legacy: bool,
    oui: &'a HashMap<String, String>,
    dns: &'a [Ipv4Addr],
    stop: &'a AtomicBool,
}

fn analizza_dispositivo(input: AnalisiInput<'_>) -> Device {
    let ip = input.ip;
    let mut mac = input.arp.get(&ip).cloned();
    if mac.is_none() && input.legacy {
        // Nella vecchia modalita' si interrogava 'arp -a <ip>' per ogni host.
        mac = arp_mac_singolo(ip);
    }
    let mac = mac.unwrap_or_else(|| "sconosciuto".to_string());
    let produttore = produttore_da_mac(&mac, input.oui);
    let (mut hostname, metodo_host) = hostname::risolvi_hostname(
        ip,
        input.dns,
        0.8,
        input.stop,
    );
    if hostname == "sconosciuto" && ip.is_loopback() {
        hostname = "localhost".to_string();
    }
    let mut etichetta = hostname.clone();
    if etichetta == "sconosciuto" && produttore != "sconosciuto" {
        etichetta = format!("[{}]", produttore);
    }
    let porte = scansiona_porte(
        ip,
        &input.opzioni.ports,
        Duration::from_secs_f64(input.opzioni.timeout.max(0.05)),
        input.opzioni.max_thread.max(4),
        input.stop,
    );

    let servizi = if input.opzioni.service && !porte.is_empty() {
        nmap_options::servizi_da_banner(
            &ip.to_string(),
            &porte,
            input.opzioni.timeout.max(0.25),
            input.stop,
        )
    } else {
        BTreeMap::new()
    };

    let mut ttl = input.ttl;
    if input.opzioni.os && ttl.is_none() {
        if let Some(Some(t)) = ping_host(ip, 300) {
            ttl = Some(t);
        }
    }
    let so = if input.opzioni.os {
        nmap_options::stima_os(ttl, &produttore, &hostname, &porte, &servizi)
    } else {
        "sconosciuto".to_string()
    };

    let confermato = !input.metodo.to_ascii_lowercase().contains("non confermato");
    Device {
        ip: ip.to_string(),
        hostname: etichetta,
        mac,
        produttore,
        porte_aperte: porte,
        servizi,
        so,
        ttl,
        metodo_hostname: metodo_host,
        fonte: input.metodo.to_string(),
        confermato,
        stato: if confermato { "up" } else { "up?" }.to_string(),
        timestamp: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
    }
}

fn ping_parallelo(
    candidati: &[Ipv4Addr],
    max_thread: usize,
    stop: &AtomicBool,
) -> Vec<(Ipv4Addr, Option<u8>)> {
    let risultati = parallel_map(candidati, max_thread.min(64).max(1), |ip| {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        ping_host(*ip, 500).map(|ttl| (*ip, ttl))
    });
    risultati.into_iter().flatten().collect()
}

fn probe_parallelo(
    candidati: &[Ipv4Addr],
    porte: &[u16],
    timeout: Duration,
    max_thread: usize,
    stop: &AtomicBool,
) -> Vec<(Ipv4Addr, EsitoTcp)> {
    parallel_map(candidati, max_thread.max(1), |ip| {
        if stop.load(Ordering::Relaxed) {
            return (*ip, EsitoTcp::Nessuno);
        }
        (*ip, sonda_tcp(*ip, porte, timeout, stop))
    })
}

/// Scopre gli host e li analizza.
pub fn esegui_scansione(
    net: &TargetNet,
    opzioni: &NmapOptions,
    oui: &HashMap<String, String>,
    dns: &[Ipv4Addr],
    logger: &Logger,
    language: Language,
    stop: &AtomicBool,
    progress: ProgressFn<'_>,
) -> (Vec<Device>, ScanStats) {
    let inizio = Instant::now();
    let ip_locale = net.ip_local;
    let gateway = net.gateway;
    let candidati = net.candidates();
    let locale_in_rete = ip_locale.map(|ip| net.contains(ip)).unwrap_or(false);

    logger.info(
        "scanner",
        "scan_started",
        &format!(
            "{} - {} {} - {}: {}",
            net.descrizione(),
            net.num_addresses(),
            language.text("addresses", "indirizzi"),
            language.text("local IP", "IP locale"),
            ip_locale.map(|i| i.to_string()).unwrap_or_else(|| {
                language.text("Unknown", "Sconosciuto").to_string()
            })
        ),
    );
    logger.info("scanner", "options", &opzioni.descrizione(language));
    logger.info(
        "scanner",
        "oui_database",
        &format!(
            "{} {}",
            crate::oui::numero_voci(oui),
            language.text("entries", "voci")
        ),
    );
    logger.info(
        "scanner",
        "mode",
        if opzioni.legacy {
            language.text(
                "LEGACY (ARP + parallel TCP + ping)",
                "TRADIZIONALE (ARP + TCP parallelo + ping)"
            )
        } else {
            language.text(
                "MODERN (mDNS/SSDP/NBNS + ARP + TCP/ICMP probes)",
                "ESTESA (mDNS/SSDP/NBNS + ARP + sonde TCP/ICMP)"
            )
        },
    );

    let mut arp = leggi_tabella_arp(Some(net));
    if locale_in_rete {
        if let Some(local) = ip_locale {
            if let Some(mac_pc) = net::mac_locale(local) {
                arp.insert(local, mac_pc);
            }
        }
    }
    logger.info(
        "scanner",
        "initial_arp_cache",
        &format!(
            "{} {}",
            arp.len(),
            language.text("MAC addresses found", "indirizzi MAC rilevati")
        ),
    );

    let mut attivi: HashSet<Ipv4Addr> = HashSet::new();
    let mut deboli: HashSet<Ipv4Addr> = HashSet::new();
    let mut ttl: HashMap<Ipv4Addr, Option<u8>> = HashMap::new();
    let mut fonti: HashMap<Ipv4Addr, String> = HashMap::new();

    if opzioni.legacy {
        progress("1/3 - ARP cache (legacy)", 5);
        for ip in arp.keys() {
            attivi.insert(*ip);
            fonti.entry(*ip).or_insert_with(|| "ARP".to_string());
        }

        progress("2/3 - Parallel TCP scan (legacy)", 20);
        let porte_discovery: Vec<u16> = {
            let filtrate: Vec<u16> = PORTE_LEGACY_DISCOVERY
                .iter()
                .copied()
                .filter(|p| opzioni.ports.contains(p))
                .collect();
            if filtrate.is_empty() {
                PORTE_LEGACY_DISCOVERY.to_vec()
            } else {
                filtrate
            }
        };
        logger.info(
            "scanner",
            "parallel_tcp_scan",
            &format!(
                "{}: {:?}",
                language.text("discovery ports", "porte di rilevamento"),
                porte_discovery
            ),
        );
        let esiti = probe_parallelo(
            &candidati,
            &porte_discovery,
            opzioni.timeout_dur(),
            opzioni.max_thread,
            stop,
        );
        for (ip, esito) in esiti {
            if esito == EsitoTcp::Open {
                attivi.insert(ip);
                fonti.entry(ip).or_insert_with(|| "TCP".to_string());
            }
        }
        arp = leggi_tabella_arp(Some(net));

        if attivi.is_empty() && !stop.load(Ordering::Relaxed) {
            progress("3/3 - Parallel ping (legacy fallback)", 35);
            logger.info(
                "scanner",
                "ping_fallback",
                language.text(
                    "No hosts found through ARP or TCP.",
                    "Nessun host rilevato tramite ARP o TCP."
                ),
            );
            for (ip, valore_ttl) in ping_parallelo(&candidati, opzioni.max_thread, stop) {
                if Some(ip) == gateway && !arp.contains_key(&ip) {
                    continue;
                }
                if arp.contains_key(&ip) {
                    attivi.insert(ip);
                    fonti.insert(ip, "ICMP+ARP".to_string());
                    if valore_ttl.is_some() {
                        ttl.insert(ip, valore_ttl);
                    }
                } else {
                    deboli.insert(ip);
                    fonti.entry(ip).or_insert_with(|| "Unconfirmed ICMP".to_string());
                }
            }
        }
        arp = leggi_tabella_arp(Some(net));
    } else {
        progress("1/5 - Reading the ARP cache", 5);
        for ip in arp.keys() {
            attivi.insert(*ip);
            fonti.entry(*ip).or_insert_with(|| "ARP".to_string());
        }

        progress("2/5 - Probing active hosts", 20);
        let mut porte_sonda: Vec<u16> = Vec::new();
        for p in PORTE_PROBE.iter().chain(opzioni.ports.iter()) {
            if !porte_sonda.contains(p) {
                porte_sonda.push(*p);
            }
        }
        if opzioni.skip_discovery {
            for ip in &candidati {
                attivi.insert(*ip);
                fonti.entry(*ip).or_insert_with(|| "-Pn".to_string());
            }
        } else {
            let esiti = probe_parallelo(
                &candidati,
                &porte_sonda,
                opzioni.timeout_dur(),
                opzioni.max_thread,
                stop,
            );
            arp = leggi_tabella_arp(Some(net));
            for ip in arp.keys() {
                attivi.insert(*ip);
                fonti.entry(*ip).or_insert_with(|| "ARP".to_string());
            }
            for (ip, esito) in esiti {
                match esito {
                    EsitoTcp::Open => {
                        attivi.insert(ip);
                        fonti.entry(ip).or_insert_with(|| "TCP".to_string());
                    }
                    EsitoTcp::Up => {
                        if arp.contains_key(&ip) {
                            attivi.insert(ip);
                            fonti.entry(ip).or_insert_with(|| "ARP+TCP".to_string());
                        } else {
                            deboli.insert(ip);
                            fonti.entry(ip).or_insert_with(|| "Unconfirmed TCP".to_string());
                        }
                    }
                    EsitoTcp::Nessuno => {}
                }
            }

            progress("3/5 - Passive discovery (mDNS / SSDP / NBNS)", 35);
            let durata = Duration::from_secs_f64(
                (opzioni.timeout * 2.0).clamp(0.6, 1.5),
            );
            let passivi = hostname::scopri_passivi(net, durata);
            logger.info(
                "scanner",
                "passive_discovery",
                &format!(
                    "{} {} mDNS/SSDP/NBNS",
                    passivi.len(),
                    language.text("hosts discovered via", "host rilevati tramite")
                ),
            );
            for (ip, metodo) in passivi {
                attivi.insert(ip);
                fonti.insert(ip, metodo);
                deboli.remove(&ip);
            }
            arp = leggi_tabella_arp(Some(net));
            for ip in arp.keys() {
                attivi.insert(*ip);
                fonti.entry(*ip).or_insert_with(|| "ARP".to_string());
            }
        }

        progress("4/5 - ICMP fallback", 45);
        let mancanti: Vec<Ipv4Addr> = candidati
            .iter()
            .copied()
            .filter(|ip| !attivi.contains(ip))
            .collect();
        if !mancanti.is_empty() && !stop.load(Ordering::Relaxed) {
            for (ip, valore_ttl) in ping_parallelo(&mancanti, opzioni.max_thread, stop) {
                if arp.contains_key(&ip) {
                    attivi.insert(ip);
                    fonti.insert(ip, "ICMP+ARP".to_string());
                    if valore_ttl.is_some() {
                        ttl.insert(ip, valore_ttl);
                    }
                } else if Some(ip) == gateway {
                    // Il router risponde al ping per IP non assegnati:
                    // non e' un dispositivo reale.
                    continue;
                } else {
                    deboli.insert(ip);
                    fonti.entry(ip).or_insert_with(|| "ICMP non confermato".to_string());
                }
            }
        }
        arp = leggi_tabella_arp(Some(net));

        if locale_in_rete {
            if let Some(local) = ip_locale {
                attivi.insert(local);
                fonti.insert(local, "THIS DEVICE".to_string());
            }
        }
    }

    // Single target (/32 or /31): if it responds, it is the requested device.
    if net.is_single() {
        for ip in deboli.clone() {
            attivi.insert(ip);
                fonti.insert(ip, "Single target (TCP/ICMP)".to_string());
        }
        deboli.clear();
        if net.is_loopback_target() {
            for ip in &candidati {
                attivi.insert(*ip);
                fonti.entry(*ip).or_insert_with(|| "loopback".to_string());
            }
        }
    }

    // In legacy mode, the local computer was excluded.
    if opzioni.legacy && locale_in_rete && !net.is_single() {
        if let Some(local) = ip_locale {
            attivi.remove(&local);
            deboli.remove(&local);
        }
    }
    if let Some(local) = ip_locale {
        if !net.contains(local) {
            attivi.remove(&local);
            deboli.remove(&local);
        }
    }

    logger.info(
        "scanner",
        "confirmed_hosts",
        &format!(
            "{} ({}: {})",
            attivi.len(),
            language.text("without ARP confirmation", "senza conferma ARP"),
            deboli.len()
        ),
    );

    // Recupero host senza MAC che risolvono un hostname (max 128).
    if !deboli.is_empty() && opzioni.recupera_senza_arp && !stop.load(Ordering::Relaxed) {
        progress("Checking unconfirmed hosts using hostnames", 92);
        let mut deboli_vec: Vec<Ipv4Addr> = deboli.iter().copied().take(128).collect();
        deboli_vec.sort();
        let recuperi = parallel_map(&deboli_vec, opzioni.max_thread.min(64).max(1), |ip| {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            let (nome, metodo) = hostname::risolvi_hostname(*ip, dns, 0.45, stop);
            if nome != "sconosciuto" {
                Some((*ip, metodo))
            } else {
                None
            }
        });
        for r in recuperi.into_iter().flatten() {
            attivi.insert(r.0);
            fonti.insert(r.0, format!("Hostname {} (without ARP confirmation)", r.1));
        }
    }

    progress("5/5 - Identifying devices", 60);
    let mut ordinati: Vec<Ipv4Addr> = attivi.into_iter().collect();
    ordinati.sort();
    if ordinati.len() > 4096 {
        ordinati.truncate(4096);
    }

    let analisi = parallel_map(&ordinati, opzioni.max_thread.min(8).max(2), |ip| {
        analizza_dispositivo(AnalisiInput {
            ip: *ip,
            arp: &arp,
            ttl: ttl.get(ip).copied().flatten(),
            opzioni,
            metodo: fonti.get(ip).map(String::as_str).unwrap_or("ARP"),
            legacy: opzioni.legacy,
            oui,
            dns,
            stop,
        })
    });
    let _ = locale_in_rete;

    let mut dispositivi: Vec<Device> = analisi;
    // Le sonde possono aver aggiornato la cache ARP: recupera MAC mancanti.
    arp = leggi_tabella_arp(Some(net));
    for d in &mut dispositivi {
        if d.mac == "sconosciuto" {
            if let Ok(ip) = d.ip.parse::<Ipv4Addr>() {
                if let Some(mac) = arp.get(&ip) {
                    d.mac = mac.clone();
                    d.produttore = produttore_da_mac(mac, oui);
                    d.fonte.push_str("+ARP");
                    d.confermato = true;
                    d.stato = "up".to_string();
                }
            }
        }
    }
    dispositivi.sort_by_key(|d| {
        d.ip.parse::<Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(u32::MAX)
    });

    for (i, d) in dispositivi.iter().enumerate() {
        let pct = 60 + (30 * (i + 1) / dispositivi.len().max(1)) as u8;
        progress("5/5 - Identifying devices", pct);
        logger.info(
            "scanner",
            "device_found",
            &format!(
                "{} | {} | {} | {} | {}: {:?} | {}: {}",
                d.ip,
                display_value(&d.hostname, language),
                display_value(&d.mac, language),
                display_value(&d.produttore, language),
                language.text("open TCP ports", "porte TCP aperte"),
                d.porte_aperte,
                language.text("source", "fonte"),
                d.fonte
            ),
        );
    }

    let secondi = inizio.elapsed().as_secs_f64();
    let stats = ScanStats {
        dispositivi: dispositivi.len(),
        con_mac: dispositivi
            .iter()
            .filter(|d| d.mac != "sconosciuto")
            .count(),
        con_hostname: dispositivi
            .iter()
            .filter(|d| d.hostname != "sconosciuto")
            .count(),
        con_produttore: dispositivi
            .iter()
            .filter(|d| d.produttore != "sconosciuto")
            .count(),
        secondi,
        indirizzi_scansionati: net.num_addresses(),
    };
    logger.info(
        "scanner",
            "scan_completed",
        &if language == Language::English {
            format!(
                "Scan complete: {} IP addresses ({} active hosts) scanned in {:.2} seconds",
                net.num_addresses(),
                dispositivi.len(),
                secondi
            )
        } else {
            format!(
                "Scansione completata: {} indirizzi IP ({} host attivi) verificati in {:.2} secondi",
                net.num_addresses(),
                dispositivi.len(),
                secondi
            )
        },
    );
    (dispositivi, stats)
}
