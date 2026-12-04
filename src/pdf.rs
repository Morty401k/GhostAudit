//! Generatore PDF minimale scritto a mano (solo ASCII, font Helvetica).
//! Nessuna dipendenza esterna: produce un PDF 1.4 valido.

pub const PAGE_W: f32 = 595.0;
pub const PAGE_H: f32 = 842.0;
pub const MARGIN: f32 = 45.0;

pub struct PdfDoc {
    pages: Vec<Vec<String>>,
    current: Vec<String>,
    y: f32,
    margin: f32,
}

/// Converte testo in ASCII puro (accenti traslitterati, bullet -> '-').
pub fn ascii_fix(testo: &str) -> String {
    let mut out = String::with_capacity(testo.len());
    for c in testo.chars() {
        let sostituto: &str = match c {
            'à' | 'á' | 'â' | 'ä' | 'ã' | 'å' => "a",
            'À' | 'Á' | 'Â' | 'Ä' | 'Ã' | 'Å' => "A",
            'è' | 'é' | 'ê' | 'ë' => "e",
            'È' | 'É' | 'Ê' | 'Ë' => "E",
            'ì' | 'í' | 'î' | 'ï' => "i",
            'Ì' | 'Í' | 'Î' | 'Ï' => "I",
            'ò' | 'ó' | 'ô' | 'ö' | 'õ' => "o",
            'Ò' | 'Ó' | 'Ô' | 'Ö' | 'Õ' => "O",
            'ù' | 'ú' | 'û' | 'ü' => "u",
            'Ù' | 'Ú' | 'Û' | 'Ü' => "U",
            'ç' => "c",
            'Ç' => "C",
            'ñ' => "n",
            'Ñ' => "N",
            '•' => "-",
            '–' | '—' => "-",
            '’' | '‘' => "'",
            '“' | '”' => "\"",
            '…' => "...",
            '\t' => " ",
            _ => {
                if c.is_ascii() && (c == '\n' || c == '\r' || (' '..='~').contains(&c)) {
                    if c == '\n' || c == '\r' {
                        " "
                    } else {
                        // copia diretta sotto
                        out.push(c);
                        continue;
                    }
                } else {
                    "?"
                }
            }
        };
        out.push_str(sostituto);
    }
    out
}

fn escape_pdf(testo: &str) -> String {
    let mut out = String::with_capacity(testo.len() + 8);
    for c in testo.chars() {
        match c {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out
}

impl PdfDoc {
    pub fn new() -> Self {
        let mut doc = Self {
            pages: Vec::new(),
            current: Vec::new(),
            y: 0.0,
            margin: MARGIN,
        };
        doc.add_page();
        doc
    }

    pub fn add_page(&mut self) {
        if !self.current.is_empty() {
            self.pages.push(std::mem::take(&mut self.current));
        } else if self.pages.is_empty() && !self.current.is_empty() {
            self.pages.push(std::mem::take(&mut self.current));
        }
        self.y = PAGE_H - self.margin;
    }

    pub fn ensure_space(&mut self, altezza: f32) {
        if self.y - altezza < self.margin {
            self.add_page();
        }
    }

    fn draw(&mut self, x: f32, baseline: f32, size: f32, font: &str, colore: (u8, u8, u8), testo: &str) {
        let (r, g, b) = colore;
        let riga = format!(
            "BT /{} {:.2} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} {:.2} Tm ({}) Tj ET",
            font,
            size,
            r as f32 / 255.0,
            g as f32 / 255.0,
            b as f32 / 255.0,
            x,
            baseline,
            escape_pdf(&ascii_fix(testo))
        );
        self.current.push(riga);
    }

    /// Riga di testo con a capo automatico. Ritorna l'altezza usata.
    pub fn paragraph(
        &mut self,
        testo: &str,
        size: f32,
        font: &str,
        colore: (u8, u8, u8),
        indent: f32,
    ) {
        let larghezza = PAGE_W - 2.0 * self.margin - indent;
        let fattore = if font == "F2" { 0.56 } else { 0.50 };
        let max_chars = ((larghezza / (size * fattore)).floor() as usize).max(10);
        let mut riga = String::new();
        let mut righe: Vec<String> = Vec::new();

        for parola in ascii_fix(testo).split_whitespace() {
            if parola.chars().count() > max_chars {
                if !riga.is_empty() {
                    righe.push(std::mem::take(&mut riga));
                }
                let mut corrente = String::new();
                for c in parola.chars() {
                    corrente.push(c);
                    if corrente.chars().count() >= max_chars {
                        righe.push(std::mem::take(&mut corrente));
                    }
                }
                if !corrente.is_empty() {
                    riga = corrente;
                }
                continue;
            }
            let lunghezza = riga.chars().count() + 1 + parola.chars().count();
            if !riga.is_empty() && lunghezza > max_chars {
                righe.push(std::mem::take(&mut riga));
            }
            if !riga.is_empty() {
                riga.push(' ');
            }
            riga.push_str(parola);
        }
        if !riga.is_empty() {
            righe.push(riga);
        }
        if righe.is_empty() {
            righe.push(String::new());
        }

        let line_h = size * 1.4;
        for r in righe {
            self.ensure_space(line_h);
            let baseline = self.y - size;
            self.draw(self.margin + indent, baseline, size, font, colore, &r);
            self.y -= line_h;
        }
    }

    pub fn heading(&mut self, testo: &str, size: f32) {
        self.ensure_space(size * 2.2);
        self.y -= 8.0;
        let baseline = self.y - size;
        self.draw(self.margin, baseline, size, "F2", (25, 30, 40), testo);
        self.y = baseline - size * 0.6;
    }

    pub fn line(&mut self) {
        self.ensure_space(10.0);
        self.y -= 2.0;
        let riga = format!(
            "q 0.80 0.83 0.87 RG 0.7 w {:.2} {:.2} m {:.2} {:.2} l S Q",
            self.margin,
            self.y,
            PAGE_W - self.margin,
            self.y
        );
        self.current.push(riga);
        self.y -= 8.0;
    }

    pub fn spazio(&mut self, h: f32) {
        self.y -= h;
    }

    /// Riga tabellare con colonne a larghezza fissa.
    pub fn table_row(
        &mut self,
        celle: &[String],
        larghezze: &[f32],
        size: f32,
        font: &str,
        colore: (u8, u8, u8),
        riga_altezza: f32,
    ) {
        self.ensure_space(riga_altezza);
        let baseline = self.y - size - 1.5;
        let mut x = self.margin;
        for (i, cella) in celle.iter().enumerate() {
            let larghezza = larghezze.get(i).copied().unwrap_or(60.0);
            let max_chars = ((larghezza - 4.0) / (size * 0.50)).floor().max(3.0) as usize;
            let mut testo: String = cella.chars().take(max_chars).collect();
            if cella.chars().count() > max_chars && max_chars > 2 {
                testo = testo.chars().take(max_chars - 1).collect::<String>() + ".";
            }
            self.draw(x + 2.0, baseline, size, font, colore, &testo);
            x += larghezza;
        }
        self.y -= riga_altezza;
    }

    pub fn finish(mut self) -> Vec<u8> {
        if !self.current.is_empty() || self.pages.is_empty() {
            self.pages.push(std::mem::take(&mut self.current));
        }
        let n = self.pages.len().max(1);
        let max_id = 6 + (n - 1) * 2 + 1;

        let mut out: Vec<u8> = Vec::with_capacity(16 * 1024);
        out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
        let mut offsets = vec![0usize; max_id + 1];

        let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 6 + i * 2)).collect();
        for id in 1..=max_id {
            offsets[id] = out.len();
            let corpo: Vec<u8> = match id {
                1 => b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                2 => format!(
                    "<< /Type /Pages /Kids [{}] /Count {} >>",
                    kids.join(" "),
                    n
                )
                .into_bytes(),
                3 => b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
                4 => b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_vec(),
                5 => b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>".to_vec(),
                _ => {
                    if id >= 6 && (id - 6) % 2 == 0 {
                        let _pagina = (id - 6) / 2;
                        let contenuto_id = id + 1;
                        format!(
                            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.0} {:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
                            PAGE_W, PAGE_H, contenuto_id
                        )
                        .into_bytes()
                    } else {
                        let pagina = (id - 7) / 2;
                        let contenuto = self
                            .pages
                            .get(pagina)
                            .map(|ops| ops.join("\n"))
                            .unwrap_or_default();
                        let mut v = format!("<< /Length {} >>\nstream\n", contenuto.len()).into_bytes();
                        v.extend_from_slice(contenuto.as_bytes());
                        v.extend_from_slice(b"\nendstream");
                        v
                    }
                }
            };
            out.extend_from_slice(format!("{} 0 obj\n", id).as_bytes());
            out.extend_from_slice(&corpo);
            out.extend_from_slice(b"\nendobj\n");
        }

        let xref_pos = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", max_id + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for id in 1..=max_id {
            out.extend_from_slice(format!("{:010} 00000 n \n", offsets[id]).as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                max_id + 1,
                xref_pos
            )
            .as_bytes(),
        );
        out
    }
}
