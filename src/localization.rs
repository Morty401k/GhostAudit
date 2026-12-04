/// Supported interface and report languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    Italian,
}

impl Language {
    /// Unknown or missing config values deliberately fall back to English.
    pub fn from_code(value: &str) -> Self {
        if value.trim().eq_ignore_ascii_case("IT") {
            Self::Italian
        } else {
            Self::English
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::English => "EN",
            Self::Italian => "IT",
        }
    }

    pub const fn text(self, english: &'static str, italian: &'static str) -> &'static str {
        match self {
            Self::English => english,
            Self::Italian => italian,
        }
    }
}

/// User-facing labels for values retained in the existing data format.
pub fn display_value(value: &str, language: Language) -> &str {
    match (value, language) {
        ("sconosciuto", Language::English) => "Unknown",
        ("sconosciuto", Language::Italian) => "Sconosciuto",
        ("MAC locale / randomizzato", Language::English) => {
            "Locally administered / randomized MAC"
        }
        ("MAC locale / randomizzato", Language::Italian) => "MAC locale / randomizzato",
        (
            "Possible Samsung Galaxy S21 / Android (unverified hostname guess)",
            Language::English,
        ) => "Possible Samsung Galaxy S21 / Android (unverified hostname guess)",
        (
            "Possible Samsung Galaxy S21 / Android (unverified hostname guess)",
            Language::Italian,
        ) => "Possibile Samsung Galaxy S21 / Android (ipotesi non verificata dal nome host)",
        ("Sistema virtuale", Language::English) => "Virtual machine",
        ("Sistema virtuale", Language::Italian) => "Macchina virtuale",
        ("Dispositivo di rete", Language::English) => "Network device",
        ("Dispositivo di rete", Language::Italian) => "Dispositivo di rete",
        _ => value,
    }
}

/// Human-readable scenario labels; stored IDs remain unchanged.
pub fn scenario_label(id: &str, language: Language) -> &str {
    match (id, language) {
        ("port_scan_silenzioso", Language::English) => "Port Exposure Check",
        ("port_scan_silenzioso", Language::Italian) => "Verifica delle porte TCP esposte",
        ("smb_enumerazione", Language::English) => "SMB Service Reachability Check",
        ("smb_enumerazione", Language::Italian) => "Verifica della raggiungibilità del servizio SMB",
        ("ssh_credenziali_deboli", Language::English) => "SSH Service Reachability Check",
        ("ssh_credenziali_deboli", Language::Italian) => "Verifica della raggiungibilità del servizio SSH",
        ("esfiltrazione_simulata", Language::English) => "Synthetic HTTP Transfer Check",
        ("esfiltrazione_simulata", Language::Italian) => "Verifica del trasferimento HTTP con dati sintetici",
        _ => id,
    }
}

/// Converts legacy config values into labels suitable for the interface.
pub fn scan_mode_label(value: &str, language: Language) -> &'static str {
    let legacy = matches!(
        value.to_ascii_lowercase().as_str(),
        "vecchia" | "legacy" | "old" | "classica"
    );
    match (legacy, language) {
        (true, Language::English) => "Legacy",
        (false, Language::English) => "Modern",
        (true, Language::Italian) => "Tradizionale",
        (false, Language::Italian) => "Estesa",
    }
}

/// Translates the short progress descriptions emitted by scanner workers.
pub fn localize_phase(value: &str, language: Language) -> String {
    if language == Language::English {
        return value.to_string();
    }
    match value {
        "Waiting" => "In attesa".to_string(),
        "Starting audit" => "Avvio della verifica".to_string(),
        "Starting network scan" => "Avvio della scansione di rete".to_string(),
        "Running security checks" => "Esecuzione dei controlli di sicurezza".to_string(),
        "Generating PDF report" => "Generazione del report PDF".to_string(),
        "1/3 - ARP cache (legacy)" => "1/3 - Lettura della cache ARP (tradizionale)".to_string(),
        "2/3 - Parallel TCP scan (legacy)" => {
            "2/3 - Verifica TCP parallela (tradizionale)".to_string()
        }
        "3/3 - Parallel ping (legacy fallback)" => {
            "3/3 - Ping parallelo (metodo alternativo)".to_string()
        }
        "1/5 - Reading the ARP cache" => "1/5 - Lettura della cache ARP".to_string(),
        "2/5 - Probing active hosts" => "2/5 - Verifica degli host attivi".to_string(),
        "3/5 - Passive discovery (mDNS / SSDP / NBNS)" => {
            "3/5 - Rilevamento passivo (mDNS / SSDP / NBNS)".to_string()
        }
        "4/5 - ICMP fallback" => "4/5 - Verifica ICMP alternativa".to_string(),
        "5/5 - Identifying devices" => "5/5 - Identificazione dei dispositivi".to_string(),
        "Checking unconfirmed hosts using hostnames" => {
            "Verifica degli host non confermati tramite hostname".to_string()
        }
        other => other.to_string(),
    }
}

/// Translates explanatory notes stored with individual check results.
pub fn localize_note(value: &str, language: Language) -> String {
    if language == Language::English {
        return value.to_string();
    }
    match value {
        "Invalid IP address." => "Indirizzo IP non valido.".to_string(),
        "Port 445 is closed." => "La porta TCP 445 risulta chiusa.".to_string(),
        "Port 22 is closed." => "La porta TCP 22 risulta chiusa.".to_string(),
        "Shared-folder enumeration was not performed. This check only verifies whether the SMB service is reachable." => {
            "Non è stata eseguita l'enumerazione delle cartelle condivise. Questo controllo verifica esclusivamente la raggiungibilità del servizio SMB.".to_string()
        }
        "No SSH login was attempted. The listed attempts are simulations only; no successful login is claimed." => {
            "Non è stato tentato alcun accesso SSH. I tentativi elencati sono simulazioni e non indicano autenticazioni riuscite.".to_string()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_code_is_case_insensitive_and_defaults_to_english() {
        assert_eq!(Language::from_code("it"), Language::Italian);
        assert_eq!(Language::from_code("EN"), Language::English);
        assert_eq!(Language::from_code("unknown"), Language::English);
    }

    #[test]
    fn scenario_ids_are_stable_across_languages() {
        assert_eq!(
            scenario_label("smb_enumerazione", Language::Italian),
            "Verifica della raggiungibilità del servizio SMB"
        );
        assert_eq!(scenario_label("custom_id", Language::English), "custom_id");
    }
}
