//! Database OUI IEEE completo (oui.txt.gz, TSV PREFIX\tVENDOR).
//! Caricamento unico con flate2; fallback incorporato nell'eseguibile.

use flate2::read::GzDecoder;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::OnceLock;

static OUI: OnceLock<HashMap<String, String>> = OnceLock::new();

const FALLBACK: &[(&str, &str)] = &[
    ("005056", "VMware"),
    ("000C29", "VMware"),
    ("080027", "VirtualBox"),
    ("B827EB", "Raspberry Pi"),
    ("DCA632", "Raspberry Pi"),
    ("E45F01", "Raspberry Pi"),
    ("D83ADD", "Raspberry Pi"),
    ("1CED6F", "FritzBox"),
    ("E0286D", "FritzBox"),
    ("C486E9", "FritzBox"),
    ("3CA62F", "Apple"),
    ("F01898", "Apple"),
    ("A4C3F0", "Apple"),
    ("001788", "Philips Hue"),
    ("ECFABC", "Samsung"),
    ("8CBEBE", "Samsung"),
    ("001A79", "Cisco"),
    ("FCFBFB", "Cisco"),
    ("503EAA", "Sony"),
    ("AC3743", "HP"),
    ("3CD92B", "HP"),
    ("00E04C", "Realtek"),
    ("0026B9", "Dell"),
    ("F8DB88", "Xiaomi"),
    ("286C07", "Xiaomi"),
    ("50642B", "Huawei"),
    ("000FE2", "Huawei"),
];

// Il file viene incorporato a compile-time: l'exe resta autonomo.
const OUI_EMBEDDED: &[u8] = include_bytes!("../oui.txt.gz");

fn parse_righe<R: Read>(reader: R, db: &mut HashMap<String, String>) {
    let buf = BufReader::new(reader);
    for riga in buf.lines().flatten() {
        if let Some((pref, vendor)) = riga.split_once('\t') {
            let pref = pref.trim().to_ascii_uppercase();
            let vendor = vendor.trim();
            if !pref.is_empty() && !vendor.is_empty() {
                db.insert(pref, vendor.to_string());
            }
        }
    }
}

/// Carica il DB una sola volta: prima accanto all'exe, poi incorporato.
pub fn carica_oui(exe_dir: &Path) -> &'static HashMap<String, String> {
    OUI.get_or_init(|| {
        let mut db: HashMap<String, String> = HashMap::new();
        let locale = exe_dir.join("oui.txt.gz");
        let mut caricato = false;
        if locale.exists() {
            if let Ok(f) = std::fs::File::open(&locale) {
                parse_righe(GzDecoder::new(f), &mut db);
                caricato = !db.is_empty();
            }
        }
        if !caricato {
            parse_righe(GzDecoder::new(OUI_EMBEDDED), &mut db);
        }
        if db.is_empty() {
            for (pref, vendor) in FALLBACK {
                db.insert((*pref).to_string(), (*vendor).to_string());
            }
        }
        db
    })
}

pub fn numero_voci(db: &HashMap<String, String>) -> usize {
    db.len()
}

/// Lookup OUI con corrispondenza piu' specifica (9, 7, 6 cifre).
pub fn produttore_da_mac(mac: &str, db: &HashMap<String, String>) -> String {
    if mac.is_empty() || mac == "sconosciuto" {
        return "sconosciuto".to_string();
    }
    let esa: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if esa.len() != 12 {
        return "sconosciuto".to_string();
    }
    // bit U/L: indirizzi localmente amministrati (spesso randomizzati)
    if matches!(esa.as_bytes().get(1), Some(b'2') | Some(b'6') | Some(b'A') | Some(b'E')) {
        return "MAC locale / randomizzato".to_string();
    }
    for lunghezza in [9usize, 7, 6] {
        if let Some(v) = db.get(&esa[..lunghezza]) {
            return v.clone();
        }
    }
    "sconosciuto".to_string()
}
