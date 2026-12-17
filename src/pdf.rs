pub type Color = (f32, f32, f32);

pub const BLACK: Color = (0.0, 0.0, 0.0);

struct Page {
    ops: String,
}

pub struct Pdf {
    pages: Vec<Page>,
    y: f32,
}

const LEFT: f32 = 50.0;
const TOP: f32 = 800.0;
const BOTTOM: f32 = 50.0;
const WIDTH: f32 = 495.0;

fn win_ansi(c: char) -> u8 {
    match c {
        '\u{20AC}' => 0x80,
        '\u{2026}' => 0x85,
        '\u{2013}' => 0x96,
        '\u{2014}' => 0x97,
        '\u{2018}' | '\u{2019}' => 0x27,
        '\u{201C}' | '\u{201D}' => 0x22,
        '\u{2192}' => b'>',
        c if (c as u32) < 0x100 && ((c as u32) < 0x80 || (c as u32) >= 0xA0) => c as u32 as u8,
        _ => b'?',
    }
}

fn escape(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for b in s.chars().map(win_ansi) {
        if matches!(b, b'(' | b')' | b'\\') {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

fn wrap(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for raw in text.split('\n') {
        let mut line = String::new();
        for word in raw.split(' ') {
            let mut word = word.to_string();
            while word.chars().count() > max_chars {
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                let head: String = word.chars().take(max_chars).collect();
                word = word.chars().skip(max_chars).collect();
                lines.push(head);
            }
            let projected =
                line.chars().count() + word.chars().count() + usize::from(!line.is_empty());
            if projected > max_chars && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&word);
        }
        lines.push(line);
    }
    lines
}

impl Pdf {
    pub fn new() -> Self {
        Pdf {
            pages: vec![Page { ops: String::new() }],
            y: TOP,
        }
    }

    pub fn space(&mut self, h: f32) {
        self.y -= h;
    }

    pub fn text(&mut self, size: f32, bold: bool, color: Color, text: &str) {
        let max_chars = (WIDTH / (size * 0.5)) as usize;
        for line in wrap(text, max_chars.max(10)) {
            let leading = size * 1.35;
            if self.y - leading < BOTTOM {
                self.pages.push(Page { ops: String::new() });
                self.y = TOP;
            }
            self.y -= leading;
            let bytes = escape(&line);
            let page = self.pages.last_mut().unwrap();
            page.ops.push_str(&format!(
                "BT /{} {} Tf {} {} {} rg {} {} Td (",
                if bold { "F2" } else { "F1" },
                size,
                color.0,
                color.1,
                color.2,
                LEFT,
                self.y
            ));
            page.ops
                .push_str(&bytes.iter().map(|&b| b as char).collect::<String>());
            page.ops.push_str(") Tj ET\n");
        }
    }

    pub fn finish(self) -> Vec<u8> {
        let mut out: Vec<u8> = b"%PDF-1.4\n".to_vec();
        let mut offsets: Vec<usize> = Vec::new();
        let n = self.pages.len();
        let page_ids: Vec<usize> = (0..n).map(|i| 5 + i * 2).collect();
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!("<< /Type /Pages /Kids [{}] /Count {} >>", page_ids.iter().map(|id| format!("{} 0 R", id)).collect::<Vec<_>>().join(" "), n).into_bytes(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_vec(),
        ];
        for (i, page) in self.pages.iter().enumerate() {
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                    page_ids[i] + 1
                )
                .into_bytes(),
            );
            let mut stream = format!("<< /Length {} >>\nstream\n", page.ops.len()).into_bytes();
            stream.extend(page.ops.chars().map(|c| c as u32 as u8));
            stream.extend(b"\nendstream");
            objects.push(stream);
        }
        for (i, obj) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend(obj);
            out.extend(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
        for o in &offsets {
            out.extend(format!("{:010} 00000 n \n", o).as_bytes());
        }
        out.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                objects.len() + 1,
                xref
            )
            .as_bytes(),
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_a_structurally_valid_document() {
        let mut p = Pdf::new();
        p.text(18.0, true, BLACK, "Rapport — clé (test) \\ é");
        for i in 0..200 {
            p.text(10.0, false, BLACK, &format!("ligne {} avec un texte assez long pour être découpé en plusieurs lignes si nécessaire, encore et encore", i));
        }
        let bytes = p.finish();
        let text: String = bytes.iter().map(|&b| b as char).collect();
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.trim_end().ends_with("%%EOF"));
        assert!(text.matches("/Type /Page ").count() > 1);
        let startxref: usize = text
            .rsplit("startxref\n")
            .next()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(bytes[startxref..].starts_with(b"xref"));
        assert!(text.contains("\\(test\\)"));
    }

    #[test]
    fn wrapping() {
        assert_eq!(wrap("aaa bbb ccc", 7), vec!["aaa bbb", "ccc"]);
        assert_eq!(wrap("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
    }
}
