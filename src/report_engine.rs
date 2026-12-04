//! Report PDF: 4 sezioni + disclaimer etico.

use crate::pdf::{ascii_fix, PdfDoc};
use crate::localization::{display_value, scenario_label, scan_mode_label, Language};
use crate::scanner::Device;
use crate::scenario_engine::ScenarioResult;
use chrono::Local;
use std::path::{Path, PathBuf};

pub struct ReportMeta<'a> {
    pub rete: &'a str,
    pub modalita: &'a str,
    pub opzioni: &'a str,
    pub language: Language,
}

fn titolo_scenario(nome: &str, language: Language) -> String {
    scenario_label(nome, language).to_string()
}

pub fn genera_report(
    cartella: &Path,
    sessione: &str,
    dispositivi: &[Device],
    risultati: &[ScenarioResult],
    meta: &ReportMeta<'_>,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(cartella)?;
    let percorso = cartella.join(format!("ghostaudit_audit_report_{}.pdf", sessione));

    let totale = risultati.len();
    let rilevabili = risultati.iter().filter(|r| r.rilevabile).count();
    let non_rilevati = totale.saturating_sub(rilevabili);
    let percentuale = if totale > 0 {
        rilevabili as f64 / totale as f64 * 100.0
    } else {
        0.0
    };
    let (livello, colore_livello) = if percentuale >= 75.0 {
        (
            meta.language.text("HIGH", "ELEVATO"),
            (180, 30, 30),
        )
    } else if percentuale >= 40.0 {
        (
            meta.language.text("MODERATE", "MODERATO"),
            (200, 130, 0),
        )
    } else {
        (meta.language.text("LOW", "BASSO"), (30, 130, 60))
    };

    let mut doc = PdfDoc::new();
    doc.heading(
        meta.language.text(
            "GhostAudit - Network Security Audit Report",
            "GhostAudit - Report di audit della sicurezza di rete"
        ),
        22.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}",
            meta.language.text("Session", "Sessione"),
            sessione
        ),
        10.0,
        "F1",
        (100, 100, 100),
        0.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}",
            meta.language.text("Generated", "Generato il"),
            Local::now().format("%d/%m/%Y %H:%M:%S")
        ),
        10.0,
        "F1",
        (100, 100, 100),
        0.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}   {}: {}   {}: {}",
            meta.language.text("Network", "Rete"),
            meta.rete,
            meta.language.text("Mode", "Modalità"),
            scan_mode_label(meta.modalita, meta.language),
            meta.language.text("Options", "Opzioni"),
            meta.opzioni
        ),
        10.0,
        "F1",
        (100, 100, 100),
        0.0,
    );
    doc.line();

    // ── 1. Executive summary ────────────────────────────────────
    doc.heading(
        meta.language.text("1. Executive Summary", "1. Riepilogo esecutivo"),
        15.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}",
            meta.language.text("Devices found", "Dispositivi rilevati"),
            dispositivi.len()
        ),
        11.0,
        "F1",
        (50, 50, 50),
        0.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}",
            meta.language.text("Checks completed", "Controlli completati"),
            totale
        ),
        11.0,
        "F1",
        (50, 50, 50),
        0.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}",
            meta.language.text(
                "Checks with a potential exposure observed",
                "Controlli con potenziale esposizione rilevata"
            ),
            rilevabili
        ),
        11.0,
        "F1",
        (50, 50, 50),
        0.0,
    );
    doc.paragraph(
        &format!(
            "{}: {}",
            meta.language.text(
                "Checks with no potential exposure observed",
                "Controlli senza potenziale esposizione rilevata"
            ),
            non_rilevati
        ),
        11.0,
        "F1",
        (50, 50, 50),
        0.0,
    );
    doc.spazio(4.0);
    doc.paragraph(
        meta.language.text(
            "Potential exposure indicator:",
            "Indicatore di potenziale esposizione:"
        ),
        11.0,
        "F2",
        (40, 40, 40),
        0.0,
    );
    doc.paragraph(
        &format!(
            "{} ({:.0}% {})",
            livello, percentuale
            , meta.language.text(
                "of checks flagged",
                "dei controlli con segnalazione"
            )
        ),
        13.0,
        "F2",
        colore_livello,
        0.0,
    );
    doc.paragraph(
        meta.language.text(
            "This indicator summarizes conditions observed by these checks. It does not confirm that a security monitoring system detected an event, and it is not a complete security assessment.",
            "Questo indicatore riassume le condizioni osservate dai controlli eseguiti. Non conferma che un sistema di monitoraggio della sicurezza abbia rilevato un evento e non costituisce una valutazione completa della sicurezza."
        ),
        9.0,
        "F3",
        (100, 100, 100),
        8.0,
    );
    doc.line();

    // ── 2. Devices found ────────────────────────────────────────
    doc.heading(
        meta.language.text("2. Devices Found on the Network", "2. Dispositivi rilevati nella rete"),
        15.0,
    );
    if dispositivi.is_empty() {
        doc.paragraph(
            meta.language.text("No devices were found.", "Non è stato rilevato alcun dispositivo."),
            11.0,
            "F3",
            (80, 80, 80),
            0.0,
        );
    } else {
        let larghezze = [78.0, 96.0, 82.0, 84.0, 80.0, 85.0];
        let header: Vec<String> = [
            "IP",
            meta.language.text("Hostname", "Nome host"),
            "MAC",
            meta.language.text("Vendor", "Produttore"),
            meta.language.text("Open TCP ports", "Porte TCP aperte"),
            meta.language.text("OS estimate", "SO stimato"),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        doc.table_row(&header, &larghezze, 8.5, "F2", (30, 30, 30), 15.0);
        for d in dispositivi {
            let porte = if d.porte_aperte.is_empty() {
                meta.language.text("None", "Nessuna").to_string()
            } else {
                d.porte_aperte
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let riga = vec![
                d.ip.clone(),
                display_value(&d.hostname, meta.language).to_string(),
                display_value(&d.mac, meta.language).to_string(),
                display_value(&d.produttore, meta.language).to_string(),
                porte,
                display_value(&d.so, meta.language).to_string(),
            ];
            let colore = if d.confermato { (50, 50, 50) } else { (140, 110, 20) };
            doc.table_row(&riga, &larghezze, 8.5, "F1", colore, 14.0);
        }
        // Dettaglio servizi rilevati
        let con_servizi: Vec<&Device> = dispositivi
            .iter()
            .filter(|d| !d.servizi.is_empty())
            .collect();
        if !con_servizi.is_empty() {
            doc.spazio(4.0);
            doc.paragraph(
                meta.language.text("Services identified (-sV):", "Servizi identificati (-sV):"),
                10.0,
                "F2",
                (40, 40, 40),
                0.0,
            );
            for d in con_servizi {
                let elenco = d
                    .servizi
                    .iter()
                    .map(|(p, s)| format!("{}:{}", p, s))
                    .collect::<Vec<_>>()
                    .join("; ");
                doc.paragraph(
                    &format!("{} -> {}", d.ip, elenco),
                    9.0,
                    "F1",
                    (80, 80, 80),
                    8.0,
                );
            }
        }
    }
    doc.line();

    // ── 3. Check results ────────────────────────────────────────
    doc.heading(
        meta.language.text("3. Check Results", "3. Esiti dei controlli"),
        15.0,
    );
    if risultati.is_empty() {
        doc.paragraph(
            meta.language.text("No checks were completed.", "Non è stato completato alcun controllo."),
            11.0,
            "F3",
            (80, 80, 80),
            0.0,
        );
    } else {
        for (i, r) in risultati.iter().enumerate() {
            doc.paragraph(
                &format!(
                    "{}. {} - {}: {}",
                    i + 1,
                    titolo_scenario(&r.scenario, meta.language),
                    meta.language.text("Device", "Dispositivo"),
                    r.target
                ),
                10.5,
                "F2",
                (30, 30, 30),
                0.0,
            );
            let (esito, colore) = if r.rilevabile {
                (
                    meta.language.text(
                        "Potential exposure observed",
                        "Potenziale esposizione rilevata"
                    ),
                    (180, 30, 30),
                )
            } else {
                (
                    meta.language.text(
                        "No potential exposure observed by this check",
                        "Nessuna potenziale esposizione rilevata da questo controllo"
                    ),
                    (30, 130, 60),
                )
            };
            doc.paragraph(
                &format!("{}: {}", meta.language.text("Finding", "Esito"), esito),
                9.5,
                "F1",
                colore,
                10.0,
            );
            let mut dettagli = Vec::new();
            if let Some(p) = &r.porte_aperte {
                if !p.is_empty() {
                    dettagli.push(format!(
                        "{}: {}",
                        meta.language.text("Open TCP ports", "Porte TCP aperte"),
                        p.iter()
                            .map(|x| x.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            if let Some(smb) = r.smb_aperto {
                dettagli.push(format!(
                    "{}: {}",
                    meta.language.text("SMB port 445", "Porta SMB 445"),
                    match (smb, meta.language) {
                        (true, Language::English) => "reachable",
                        (false, Language::English) => "not reachable",
                        (true, Language::Italian) => "raggiungibile",
                        (false, Language::Italian) => "non raggiungibile",
                    }
                ));
            }
            if let Some(t) = &r.tentativi {
                dettagli.push(format!(
                    "{}: {} ({})",
                    meta.language.text("Simulated SSH checks", "Verifiche SSH simulate"),
                    t.len(),
                    meta.language.text("no login attempted", "nessun accesso tentato")
                ));
            }
            if let Some(s) = r.successo {
                dettagli.push(format!(
                    "{}: {}",
                    meta.language.text("SSH authentication", "Autenticazione SSH"),
                    match (s, meta.language) {
                        (true, Language::English) => "successful",
                        (false, Language::English) => "not attempted",
                        (true, Language::Italian) => "riuscita",
                        (false, Language::Italian) => "non tentata",
                    }
                ));
            }
            if let Some(inv) = r.inviato {
                dettagli.push(format!(
                    "{}: {}",
                    meta.language.text("HTTP response received", "Risposta HTTP ricevuta"),
                    match (inv, meta.language) {
                        (true, Language::English) => "yes",
                        (false, Language::English) => "no",
                        (true, Language::Italian) => "sì",
                        (false, Language::Italian) => "no",
                    }
                ));
            }
            if let Some(shares) = &r.shares {
                if !shares.is_empty() {
                    dettagli.push(format!(
                        "{}: {}",
                        meta.language.text("SMB shares found", "Condivisioni SMB rilevate"),
                        shares.len()
                    ));
                }
            }
            for d in dettagli {
                doc.paragraph(&format!("- {}", d), 9.0, "F1", (80, 80, 80), 10.0);
            }
            if let Some(nota) = &r.nota {
                doc.paragraph(
                    &format!("{}: {}", meta.language.text("Note", "Nota"), nota),
                    9.0,
                    "F3",
                    (110, 110, 110),
                    10.0,
                );
            }
            doc.spazio(3.0);
        }
    }

    // ── 4. Recommendations ─────────────────────────────────────
    doc.add_page();
    doc.heading(
        meta.language.text("4. Recommendations", "4. Raccomandazioni"),
        15.0,
    );
    let raccomandazioni = match meta.language {
        Language::English => [
        (
            "Monitor Internal Traffic",
            "Consider an internal intrusion detection and prevention system (IDS/IPS) to identify unusual connection attempts and access to shared resources.",
        ),
        (
            "Secure SMB",
            "Disable SMBv1, restrict shared-folder access to authorized users, and enable access logging.",
        ),
        (
            "Strengthen SSH Authentication",
            "Where appropriate, disable password-based SSH login and use cryptographic keys. Consider rate-limiting repeated login attempts.",
        ),
        (
            "DLP (Data Loss Prevention)",
            "Consider data loss prevention (DLP) controls to monitor and restrict unauthorized file transfers.",
        ),
        (
            "Repeat Assessments",
            "Run authorized assessments periodically to review whether security controls remain effective.",
        ),
        ],
        Language::Italian => [
            (
                "Monitorare il traffico interno",
                "Valutare l'uso di sistemi di rilevamento e prevenzione delle intrusioni (IDS/IPS) per identificare tentativi di connessione anomali e accessi alle risorse condivise.",
            ),
            (
                "Proteggere SMB",
                "Disabilitare SMBv1, limitare l'accesso alle cartelle condivise agli utenti autorizzati e abilitare la registrazione degli accessi.",
            ),
            (
                "Rafforzare l'autenticazione SSH",
                "Quando appropriato, disabilitare l'accesso SSH tramite password e usare chiavi crittografiche. Valutare la limitazione dei tentativi di accesso ripetuti.",
            ),
            (
                "Prevenzione della perdita di dati (DLP)",
                "Valutare controlli DLP per monitorare e limitare i trasferimenti di file non autorizzati.",
            ),
            (
                "Ripetere le verifiche",
                "Eseguire periodicamente verifiche autorizzate per controllare l'efficacia dei controlli di sicurezza.",
            ),
        ],
    };
    for (titolo, testo) in raccomandazioni {
        doc.paragraph(&format!("- {}", titolo), 11.0, "F2", (40, 40, 40), 0.0);
        doc.paragraph(testo, 9.5, "F1", (80, 80, 80), 12.0);
        doc.spazio(3.0);
    }

    doc.line();
    doc.spazio(6.0);
    doc.paragraph(
        meta.language.text(
            "GhostAudit is intended only for networks you own or are explicitly authorized to assess. This report may contain sensitive network information; share it only with people who are authorized to access it. Results are indicative and should be reviewed by a qualified network or security professional. Obtain permission before scanning.",
            "GhostAudit è destinato esclusivamente a reti di tua proprietà o per cui hai un'autorizzazione esplicita. Questo report può contenere informazioni di rete riservate: condividilo solo con persone autorizzate. I risultati sono indicativi e devono essere verificati da un professionista qualificato di reti o sicurezza informatica. Ottieni l'autorizzazione prima di eseguire una scansione."
        ),
        9.0,
        "F3",
        (150, 150, 150),
        0.0,
    );

    let bytes = doc.finish();
    std::fs::write(&percorso, bytes)?;
    Ok(percorso)
}

#[allow(dead_code)]
fn _ascii(s: &str) -> String {
    ascii_fix(s)
}
