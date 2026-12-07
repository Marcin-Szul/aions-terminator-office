// darkstar-header-v1 | AUTHOR: Consigliere (Gravi, right-pty-1) | 2026-12-06 | Pure Rust Office PRO Engine (Typst PDF, Styled DOCX, ECMA-376 OpenXML XLSX)
//! Zero Python, zero external crates beyond std + serde_json.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::local_tools::run_workspace_command;

// ---------- Pure Rust PKZIP 2.0 Store + IEEE 802.3 CRC-32 ----------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn write_zip_store(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name_b = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let offset = out.len() as u32;

        // Local File Header (0x04034b50)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 (Store)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5821u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);

        // Central Directory Header (0x02014b50)
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central.extend_from_slice(&0u16.to_le_bytes()); // method 0
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x5821u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // int attr
        central.extend_from_slice(&0u32.to_le_bytes()); // ext attr
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of Central Directory (0x06054b50)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

// ---------- XML & Excel Helpers ----------

fn xml_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn col_letter(idx0: usize) -> String {
    let mut n = idx0 + 1;
    let mut s = Vec::new();
    while n > 0 {
        let rem = (n - 1) % 26;
        s.push((b'A' + rem as u8) as char);
        n = (n - 1) / 26;
    }
    s.into_iter().rev().collect()
}

fn sanitize_sheet_name(raw: &str, used: &mut BTreeSet<String>) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if matches!(c, '\\' | '/' | '*' | '?' | ':' | '[' | ']') { '_' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(31)
        .collect();
    let base = if clean.is_empty() { "Sheet".to_string() } else { clean };
    let mut cand = base.clone();
    let mut idx = 2usize;
    while used.contains(&cand) {
        let suf = format!("_{idx}");
        let prefix: String = base.chars().take(31usize.saturating_sub(suf.len())).collect();
        cand = format!("{prefix}{suf}");
        idx += 1;
    }
    used.insert(cand.clone());
    cand
}

fn build_styles_xml() -> String {
    // fills: 0=none, 1=gray125 (required by Excel), 2=#0F172A, 3=#F8FAFC, 4=#FEF3C7
    // fonts: 0=regular #1E293B, 1=bold white, 2=bold #0F172A
    // borders: 0=none, 1=thin #CBD5E1
    // cellXfs:
    //  0: default
    //  1: header (font 1, fill 2, border 1, left)
    //  2: regular general (font 0, fill 0, border 1, left)
    //  3: regular currency (font 0, fill 0, border 1, right, numFmt 164)
    //  4: regular percent (font 0, fill 0, border 1, right, numFmt 165)
    //  5: zebra general (font 0, fill 3, border 1, left)
    //  6: zebra currency (font 0, fill 3, border 1, right, numFmt 164)
    //  7: zebra percent (font 0, fill 3, border 1, right, numFmt 165)
    //  8: highlight general (font 2, fill 4, border 1, left)
    //  9: highlight currency (font 2, fill 4, border 1, right, numFmt 164)
    // 10: highlight percent (font 2, fill 4, border 1, right, numFmt 165)
    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="2">
    <numFmt numFmtId="164" formatCode="£#,##0.00"/>
    <numFmt numFmtId="165" formatCode="0.00%"/>
  </numFmts>
  <fonts count="3">
    <font><sz val="10"/><color rgb="FF1E293B"/><name val="Noto Sans"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Noto Sans"/></font>
    <font><b/><sz val="10"/><color rgb="FF0F172A"/><name val="Noto Sans"/></font>
  </fonts>
  <fills count="5">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFCBD5E1"/></left>
      <right style="thin"><color rgb="FFCBD5E1"/></right>
      <top style="thin"><color rgb="FFCBD5E1"/></top>
      <bottom style="thin"><color rgb="FFCBD5E1"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="11">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="164" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="165" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="164" fontId="0" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="165" fontId="0" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="2" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="164" fontId="2" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="165" fontId="2" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
  </cellXfs>
</styleSheet>"#.to_string()
}

fn safe_output_name(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || !trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("ERR_ARG: invalid output_name '{raw}'"));
    }
    Ok(trimmed)
}

pub fn build_spreadsheet(ws: &Path, spec: &Value) -> Result<String, String> {
    let output_name = safe_output_name(
        spec.get("output_name").and_then(|v| v.as_str()).ok_or("ERR_ARG: output_name required")?,
    )?;
    let sheets = spec.get("sheets").and_then(|v| v.as_array()).filter(|a| !a.is_empty() && a.len() <= 12)
        .ok_or("ERR_ARG: sheets must be 1..12")?;

    let office_dir = ws.join("office");
    std::fs::create_dir_all(&office_dir).map_err(|e| format!("ERR_OFFICE_DIR: {e}"))?;

    let mut used_names = BTreeSet::new();
    let mut sheet_names = Vec::new();
    let mut sheet_xmls = Vec::new();
    let mut has_formulas = false;

    for sh in sheets {
        let name_raw = sh.get("name").and_then(|v| v.as_str()).unwrap_or("Sheet");
        let name = sanitize_sheet_name(name_raw, &mut used_names);
        sheet_names.push(name);

        let cols = sh.get("columns").and_then(|v| v.as_array()).ok_or("ERR_ARG: sheet.columns required")?;
        let rows = sh.get("rows").and_then(|v| v.as_array()).ok_or("ERR_ARG: sheet.rows required")?;
        let cur_cols: BTreeSet<usize> = sh.get("currency_cols").and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as usize)).collect()).unwrap_or_default();
        let pct_cols: BTreeSet<usize> = sh.get("percent_cols").and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as usize)).collect()).unwrap_or_default();
        let hi_rows: BTreeSet<usize> = sh.get("highlight_rows").and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as usize)).collect()).unwrap_or_default();

        let mut widths: Vec<usize> = cols.iter().map(|c| c.as_str().unwrap_or("").len()).collect();
        for row in rows {
            if let Some(arr) = row.as_array() {
                for (ci, cell) in arr.iter().enumerate() {
                    if ci < widths.len() {
                        let l = match cell {
                            Value::String(s) if s.starts_with('=') => 14,
                            Value::String(s) => s.len(),
                            Value::Number(n) => n.to_string().len() + 3,
                            _ => 8,
                        };
                        widths[ci] = widths[ci].max(l);
                    }
                }
            }
        }

        let mut cols_xml = String::from("<cols>");
        for (ci, w) in widths.iter().enumerate() {
            let width = ((*w + 4).clamp(12, 44)) as f64;
            cols_xml.push_str(&format!(r#"<col min="{}" max="{}" width="{width:.1}" customWidth="1"/>"#, ci + 1, ci + 1));
        }
        cols_xml.push_str("</cols>");

        let mut data_xml = String::from(r#"<sheetData><row r="1" ht="24" customHeight="1">"#);
        for (ci, col_v) in cols.iter().enumerate() {
            let r = format!("{}1", col_letter(ci));
            let txt = col_v.as_str().unwrap_or("");
            data_xml.push_str(&format!(r#"<c r="{r}" t="inlineStr" s="1"><is><t xml:space="preserve">{}</t></is></c>"#, xml_esc(txt)));
        }
        data_xml.push_str("</row>");

        for (ri, row_v) in rows.iter().enumerate() {
            let excel_row = ri + 2;
            let is_hi = hi_rows.contains(&ri);
            let is_zebra = ri % 2 == 1;
            data_xml.push_str(&format!(r#"<row r="{excel_row}">"#));
            let empty_vec = Vec::new();
            let arr = row_v.as_array().unwrap_or(&empty_vec);
            for ci in 0..cols.len() {
                let r = format!("{}{}", col_letter(ci), excel_row);
                let kind_offset = if cur_cols.contains(&ci) { 1 } else if pct_cols.contains(&ci) { 2 } else { 0 };
                let style_id = if is_hi { 8 + kind_offset } else if is_zebra { 5 + kind_offset } else { 2 + kind_offset };
                match arr.get(ci) {
                    Some(Value::String(s)) if s.starts_with('=') => {
                        has_formulas = true;
                        data_xml.push_str(&format!(r#"<c r="{r}" s="{style_id}"><f>{}</f></c>"#, xml_esc(&s[1..])));
                    }
                    Some(Value::Number(n)) => {
                        data_xml.push_str(&format!(r#"<c r="{r}" s="{style_id}"><v>{n}</v></c>"#));
                    }
                    Some(Value::Bool(b)) => {
                        data_xml.push_str(&format!(r#"<c r="{r}" t="b" s="{style_id}"><v>{}</v></c>"#, if *b { 1 } else { 0 }));
                    }
                    Some(Value::String(s)) => {
                        data_xml.push_str(&format!(r#"<c r="{r}" t="inlineStr" s="{style_id}"><is><t xml:space="preserve">{}</t></is></c>"#, xml_esc(s)));
                    }
                    _ => {
                        data_xml.push_str(&format!(r#"<c r="{r}" s="{style_id}"/>"#));
                    }
                }
            }
            data_xml.push_str("</row>");
        }
        data_xml.push_str("</sheetData>");

        let sxml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>
  <sheetFormatPr defaultRowHeight="18"/>
  {cols_xml}
  {data_xml}
</worksheet>"#
        );
        sheet_xmls.push(sxml);
    }

    let mut ct_overrides = String::from(
        r#"<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>"#,
    );
    let mut wb_sheets = String::new();
    let mut wb_rels = String::from(
        r#"<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>"#,
    );
    for (idx, sname) in sheet_names.iter().enumerate() {
        let n = idx + 1;
        ct_overrides.push_str(&format!(
            "\n  <Override PartName=\"/xl/worksheets/sheet{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        ));
        wb_sheets.push_str(&format!(
            "\n    <sheet name=\"{}\" sheetId=\"{n}\" r:id=\"rId{n}\"/>",
            xml_esc(sname)
        ));
        wb_rels.push_str(&format!(
            "\n  <Relationship Id=\"rId{n}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{n}.xml\"/>"
        ));
    }

    let content_types = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  {ct_overrides}
</Types>"#
    );
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#.to_string();
    let workbook_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>{wb_sheets}
  </sheets>
</workbook>"#
    );
    let workbook_rels = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  {wb_rels}
</Relationships>"#
    );

    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".into(), content_types.into_bytes()),
        ("_rels/.rels".into(), root_rels.into_bytes()),
        ("xl/workbook.xml".into(), workbook_xml.into_bytes()),
        ("xl/_rels/workbook.xml.rels".into(), workbook_rels.into_bytes()),
        ("xl/styles.xml".into(), build_styles_xml().into_bytes()),
    ];
    for (idx, sxml) in sheet_xmls.into_iter().enumerate() {
        entries.push((format!("xl/worksheets/sheet{}.xml", idx + 1), sxml.into_bytes()));
    }
    let refs: Vec<(&str, Vec<u8>)> = entries.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    let zip_bytes = write_zip_store(&refs);

    let dest = office_dir.join(format!("{output_name}.xlsx"));
    if has_formulas && Path::new("/usr/bin/soffice").exists() {
        struct StageGuard(std::path::PathBuf);
        impl Drop for StageGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let stage_dir = office_dir.join(format!(".stage-xlsx-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&stage_dir).map_err(|e| format!("ERR_OFFICE_TMP: {e}"))?;
        let _stage_guard = StageGuard(stage_dir.clone());
        let stage_xlsx = stage_dir.join(format!("{output_name}.xlsx"));
        std::fs::write(&stage_xlsx, &zip_bytes).map_err(|e| format!("ERR_OFFICE_WRITE: {e}"))?;

        let (code, _out) = run_workspace_command(
            ws,
            "/usr/bin/soffice",
            |scratch| {
                let prof = scratch.join("lo-prof");
                std::fs::create_dir_all(&prof).map_err(|e| format!("ERR_OFFICE_TMP: {e}"))?;
                Ok(vec![
                    "--headless".into(),
                    "--norestore".into(),
                    "--nolockcheck".into(),
                    format!("-env:UserInstallation=file://{}", prof.display()),
                    "--convert-to".into(),
                    "html".into(),
                    "--outdir".into(),
                    stage_dir.to_string_lossy().to_string(),
                    stage_xlsx.to_string_lossy().to_string(),
                ])
            },
            30,
        )?;
        if code != 0 {
            return Err(format!("ERR_SPREADSHEET_EVAL: soffice formula check exited {code}"));
        }
        let html_path = stage_dir.join(format!("{output_name}.html"));
        let html_text = std::fs::read_to_string(&html_path)
            .map_err(|e| format!("ERR_SPREADSHEET_EVAL: missing evaluated HTML {}: {e}", html_path.display()))?;
        for err_tok in ["#NAME?", "#REF!", "#VALUE!", "#DIV/0!", "#NUM!", "#N/A", "Err:"] {
            if let Some(pos) = html_text.find(err_tok) {
                let snippet: String = html_text[pos..].chars().take(80).collect();
                return Err(format!("ERR_SPREADSHEET_EVAL: Excel formula error detected in evaluated sheet: {snippet}"));
            }
        }
        std::fs::rename(&stage_xlsx, &dest).map_err(|e| format!("ERR_OFFICE_WRITE: {e}"))?;
    } else {
        std::fs::write(&dest, &zip_bytes).map_err(|e| format!("ERR_OFFICE_WRITE: {e}"))?;
    }

    Ok(format!(
        "xlsx: {} ({} bytes, sheets: {}, sha256: {})",
        dest.display(),
        zip_bytes.len(),
        sheet_names.len(),
        crate::broker::crypto::sha256_hex(&zip_bytes)
    ))
}

// ---------- Pure Rust Markdown -> Typst PDF & Corporate HTML -> DOCX ----------

fn strip_html_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("<!--") {
        out.push_str(&rest[..idx]);
        if let Some(end) = rest[idx + 4..].find("-->") {
            rest = &rest[idx + 4 + end + 3..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out.trim().to_string()
}

fn typst_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        if matches!(ch, '\\' | '#' | '$' | '@' | '*' | '_' | '<' | '>' | '[' | ']' | '~' | '`' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn inline_typst(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while !rest.is_empty() {
        let next_bold = rest.find("**");
        let next_code = rest.find('`');
        match (next_bold, next_code) {
            (Some(b), c) if c.map_or(true, |ci| b < ci) => {
                out.push_str(&typst_escape(&rest[..b]));
                let after = &rest[b + 2..];
                if let Some(end) = after.find("**") {
                    out.push_str("#strong[");
                    out.push_str(&typst_escape(&after[..end]));
                    out.push(']');
                    rest = &after[end + 2..];
                } else {
                    out.push_str(&typst_escape("**"));
                    rest = after;
                }
            }
            (_, Some(c)) => {
                out.push_str(&typst_escape(&rest[..c]));
                let after = &rest[c + 1..];
                if let Some(end) = after.find('`') {
                    let code_lit = serde_json::to_string(&after[..end]).unwrap_or_else(|_| "\"\"".into());
                    out.push_str(&format!("#raw({code_lit})"));
                    rest = &after[end + 1..];
                } else {
                    out.push_str(&typst_escape("`"));
                    rest = after;
                }
            }
            _ => {
                out.push_str(&typst_escape(rest));
                break;
            }
        }
    }
    out
}

fn inline_html(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while !rest.is_empty() {
        let next_bold = rest.find("**");
        let next_code = rest.find('`');
        match (next_bold, next_code) {
            (Some(b), c) if c.map_or(true, |ci| b < ci) => {
                out.push_str(&xml_esc(&rest[..b]));
                let after = &rest[b + 2..];
                if let Some(end) = after.find("**") {
                    out.push_str("<strong>");
                    out.push_str(&xml_esc(&after[..end]));
                    out.push_str("</strong>");
                    rest = &after[end + 2..];
                } else {
                    out.push_str("**");
                    rest = after;
                }
            }
            (_, Some(c)) => {
                out.push_str(&xml_esc(&rest[..c]));
                let after = &rest[c + 1..];
                if let Some(end) = after.find('`') {
                    out.push_str("<code>");
                    out.push_str(&xml_esc(&after[..end]));
                    out.push_str("</code>");
                    rest = &after[end + 1..];
                } else {
                    out.push('`');
                    rest = after;
                }
            }
            _ => {
                out.push_str(&xml_esc(rest));
                break;
            }
        }
    }
    out
}

fn parse_table_block(lines: &[&str], mut i: usize) -> (Vec<String>, Vec<Vec<String>>, usize) {
    let mut rows: Vec<Vec<String>> = Vec::new();
    while i < lines.len() && lines[i].trim().starts_with('|') {
        let trimmed = lines[i].trim().trim_matches('|');
        let cells: Vec<String> = trimmed.split('|').map(|c| c.trim().to_string()).collect();
        rows.push(cells);
        i += 1;
    }
    let is_sep = rows.len() >= 2
        && rows[1]
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| matches!(ch, ':' | '-' | ' ')));
    let headers = rows.first().cloned().unwrap_or_default();
    let body = if is_sep { rows[2..].to_vec() } else { rows[1..].to_vec() };
    let ncols = headers.len().max(body.iter().map(|r| r.len()).max().unwrap_or(1)).max(1);
    let mut h = headers;
    h.resize(ncols, String::new());
    let b = body
        .into_iter()
        .map(|mut r| {
            r.resize(ncols, String::new());
            r
        })
        .collect();
    (h, b, i)
}

fn is_num_cell(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t.chars().any(|c| c.is_ascii_digit()) && t.chars().all(|c| c.is_ascii_digit() || matches!(c, '£' | '$' | '€' | ',' | '.' | '%' | '-' | '+' | '~' | ' ' | 'B' | 'K' | 'M'))
}

fn md_to_typst_body(md: &str) -> String {
    let cleaned = strip_html_comments(md);
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let s = lines[i].trim();
        if s.is_empty() {
            i += 1;
            continue;
        }
        if s.starts_with("```") {
            i += 1;
            let mut block = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                block.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            out.push(format!(
                "#block(width: 100%, fill: rgb(\"#F8FAFC\"), stroke: (left: 2.5pt + rgb(\"#C89B3C\"), rest: 0.6pt + rgb(\"#CBD5E1\")), inset: 10pt, radius: 4pt)[#text(size: 8.5pt, font: \"Liberation Mono\")[{}]]",
                typst_escape(&block.join("\n"))
            ));
            continue;
        }
        if matches!(s, "---" | "***" | "___") {
            out.push("#v(4pt)\n#line(length: 100%, stroke: 0.6pt + rgb(\"#CBD5E1\"))\n#v(4pt)".into());
            i += 1;
            continue;
        }
        if let Some(rest) = s.strip_prefix("#### ") {
            out.push(format!("==== {}", inline_typst(rest.trim())));
            i += 1;
            continue;
        }
        if let Some(rest) = s.strip_prefix("### ") {
            out.push(format!("=== {}", inline_typst(rest.trim())));
            i += 1;
            continue;
        }
        if let Some(rest) = s.strip_prefix("## ") {
            out.push(format!("#v(6pt)\n== {}\n#line(length: 100%, stroke: 0.8pt + rgb(\"#C89B3C\"))", inline_typst(rest.trim())));
            i += 1;
            continue;
        }
        if let Some(rest) = s.strip_prefix("# ") {
            out.push(format!("#v(4pt)\n= {}", inline_typst(rest.trim())));
            i += 1;
            continue;
        }
        if s.starts_with('>') {
            let mut q = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                q.push(lines[i].trim().trim_start_matches('>').trim());
                i += 1;
            }
            out.push(format!(
                "#block(width: 100%, fill: rgb(\"#FEF9EE\"), stroke: (left: 3pt + rgb(\"#C89B3C\"), rest: 0.5pt + rgb(\"#E2E8F0\")), inset: 10pt, radius: 3pt)[{}]",
                inline_typst(&q.join(" "))
            ));
            continue;
        }
        if s.starts_with('|') {
            let (headers, body, ni) = parse_table_block(&lines, i);
            i = ni;
            let ncols = headers.len();
            let aligns: Vec<&str> = (0..ncols)
                .map(|ci| {
                    let non_empty: Vec<&str> = body.iter().map(|r| r[ci].as_str()).filter(|v| !v.trim().is_empty()).collect();
                    if !non_empty.is_empty() && non_empty.iter().all(|v| is_num_cell(v)) { "right" } else { "left" }
                })
                .collect();
            let cols_str = if ncols > 5 {
                vec!["1fr"; ncols].join(", ")
            } else {
                aligns.iter().map(|&a| if a == "right" { "auto" } else { "1fr" }).collect::<Vec<_>>().join(", ")
            };
            let mut cells = Vec::new();
            for h in &headers {
                cells.push(format!("table.cell(fill: rgb(\"#0F172A\"))[#text(fill: white, weight: \"bold\", size: 8.5pt)[{}]]", inline_typst(h)));
            }
            for (ri, row) in body.iter().enumerate() {
                let bg = if ri % 2 == 1 { "#F8FAFC" } else { "#FFFFFF" };
                for c in row {
                    cells.push(format!("table.cell(fill: rgb(\"{bg}\"))[#text(size: 8.5pt)[{}]]", inline_typst(c)));
                }
            }
            out.push(format!("#table(columns: ({cols_str}), align: ({}), inset: 6pt, stroke: 0.5pt + rgb(\"#CBD5E1\"),\n  {}\n)", aligns.join(", "), cells.join(",\n  ")));
            continue;
        }
        if s.starts_with("- ") || s.starts_with("* ") {
            while i < lines.len() && (lines[i].trim().starts_with("- ") || lines[i].trim().starts_with("* ")) {
                out.push(format!("- {}", inline_typst(&lines[i].trim()[2..])));
                i += 1;
            }
            continue;
        }
        if let Some(dot) = s.find(". ") {
            if dot > 0 && dot <= 3 && s[..dot].chars().all(|c| c.is_ascii_digit()) {
                while i < lines.len() {
                    let lt = lines[i].trim();
                    if let Some(d2) = lt.find(". ") {
                        if d2 > 0 && d2 <= 3 && lt[..d2].chars().all(|c| c.is_ascii_digit()) {
                            out.push(format!("+ {}", inline_typst(&lt[d2 + 2..])));
                            i += 1;
                            continue;
                        }
                    }
                    break;
                }
                continue;
            }
        }
        let mut para = vec![s];
        i += 1;
        while i < lines.len() {
            let nxt = lines[i].trim();
            if nxt.is_empty() || nxt.starts_with('#') || nxt.starts_with('|') || nxt.starts_with('>') || nxt.starts_with("```") || matches!(nxt, "---" | "***") || nxt.starts_with("- ") || nxt.starts_with("* ") {
                break;
            }
            para.push(nxt);
            i += 1;
        }
        out.push(inline_typst(&para.join(" ")));
    }
    out.join("\n\n")
}

fn md_to_html_body(md: &str) -> String {
    let cleaned = strip_html_comments(md);
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let s = lines[i].trim();
        if s.is_empty() {
            i += 1;
            continue;
        }
        if s.starts_with("```") {
            i += 1;
            let mut block = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                block.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            out.push(format!("<pre class=\"card\">{}</pre>", xml_esc(&block.join("\n"))));
            continue;
        }
        if matches!(s, "---" | "***" | "___") {
            out.push("<hr/>".into());
            i += 1;
            continue;
        }
        if let Some(r) = s.strip_prefix("#### ") { out.push(format!("<h4>{}</h4>", inline_html(r))); i += 1; continue; }
        if let Some(r) = s.strip_prefix("### ") { out.push(format!("<h3>{}</h3>", inline_html(r))); i += 1; continue; }
        if let Some(r) = s.strip_prefix("## ") { out.push(format!("<h2>{}</h2>", inline_html(r))); i += 1; continue; }
        if let Some(r) = s.strip_prefix("# ") { out.push(format!("<h1>{}</h1>", inline_html(r))); i += 1; continue; }
        if s.starts_with('>') {
            let mut q = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                q.push(lines[i].trim().trim_start_matches('>').trim());
                i += 1;
            }
            out.push(format!("<blockquote>{}</blockquote>", inline_html(&q.join(" "))));
            continue;
        }
        if s.starts_with('|') {
            let (headers, body, ni) = parse_table_block(&lines, i);
            i = ni;
            let ths: String = headers.iter().map(|h| format!("<th>{}</th>", inline_html(h))).collect();
            let trs: String = body.iter().map(|row| {
                let tds: String = row.iter().map(|c| format!("<td>{}</td>", inline_html(c))).collect();
                format!("<tr>{tds}</tr>")
            }).collect();
            out.push(format!("<table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table>"));
            continue;
        }
        if s.starts_with("- ") || s.starts_with("* ") {
            let mut items = Vec::new();
            while i < lines.len() && (lines[i].trim().starts_with("- ") || lines[i].trim().starts_with("* ")) {
                items.push(format!("<li>{}</li>", inline_html(&lines[i].trim()[2..])));
                i += 1;
            }
            out.push(format!("<ul>{}</ul>", items.join("")));
            continue;
        }
        out.push(format!("<p>{}</p>", inline_html(s)));
        i += 1;
    }
    out.join("\n")
}

pub fn publish_document(ws: &Path, spec: &Value) -> Result<String, String> {
    let output_name = safe_output_name(
        spec.get("output_name").and_then(|v| v.as_str()).ok_or("ERR_ARG: output_name required")?,
    )?;
    let title = spec.get("title").and_then(|v| v.as_str()).unwrap_or(output_name);
    let subtitle = spec.get("subtitle").and_then(|v| v.as_str()).unwrap_or("Sovereign AI & Workflow Advisory");
    let client = spec.get("client").and_then(|v| v.as_str()).unwrap_or("AIONS");
    let date_str = spec.get("date").and_then(|v| v.as_str()).unwrap_or("2026-12-06");
    let status = spec.get("status").and_then(|v| v.as_str()).unwrap_or("CONFIDENTIAL");

    let md_text = if let Some(m) = spec.get("markdown").and_then(|v| v.as_str()) {
        m.to_string()
    } else if let Some(p) = spec.get("input_path").and_then(|v| v.as_str()) {
        std::fs::read_to_string(p).map_err(|e| format!("ERR_OFFICE_READ: {e}"))?
    } else {
        return Err("ERR_ARG: input_path or markdown required".into());
    };

    let office_dir = ws.join("office");
    std::fs::create_dir_all(&office_dir).map_err(|e| format!("ERR_OFFICE_DIR: {e}"))?;
    let formats: Vec<String> = spec.get("formats").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase())).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["pdf".into()]);

    let mut receipts = Vec::new();

    if formats.iter().any(|f| f == "pdf") {
        let typ_src = format!(
            r##"#set page(
  paper: "a4",
  margin: (top: 2.2cm, bottom: 2.0cm, left: 1.8cm, right: 1.8cm),
  header: context {{
    if counter(page).get().first() > 1 [
      #set text(size: 8pt, fill: rgb("#64748B"), font: "Noto Sans")
      #grid(columns: (1fr, auto), [AIONS — {title_e}], [{client_e}])
      #line(length: 100%, stroke: 0.4pt + rgb("#CBD5E1"))
    ]
  }},
  footer: context [
    #line(length: 100%, stroke: 0.4pt + rgb("#CBD5E1"))
    #v(2pt)
    #set text(size: 8pt, fill: rgb("#64748B"), font: "Noto Sans")
    #grid(columns: (1fr, auto), [AIONS Sovereign AI Advisory • {status_e}], [Page #counter(page).display() of #counter(page).final().first()])
  ]
)
#set text(font: "Noto Sans", size: 9.5pt, fill: rgb("#1E293B"))
#set par(leading: 0.65em, justify: false)
#show heading.where(level: 1): set text(size: 15pt, weight: "bold", fill: rgb("#0F172A"))
#show heading.where(level: 2): set text(size: 12pt, weight: "bold", fill: rgb("#0F172A"))
#show heading.where(level: 3): set text(size: 10.5pt, weight: "bold", fill: rgb("#1E3A8A"))

#box(width: 100%, fill: rgb("#0F172A"), inset: 16pt, radius: 5pt)[
  #grid(
    columns: (1fr, auto),
    gutter: 12pt,
    [
      #text(size: 8.5pt, fill: rgb("#C89B3C"), weight: "bold", tracking: 1.5pt)[AIONS • SOVEREIGN AI & WORKFLOW ADVISORY]
      #v(4pt)
      #text(size: 17pt, fill: white, weight: "bold")[{title_e}]
      #v(3pt)
      #text(size: 10pt, fill: rgb("#CBD5E1"))[{sub_e}]
    ],
    align(right + horizon)[
      #polygon(fill: rgb("#C89B3C"), (0pt, 14pt), (14pt, 0pt), (28pt, 14pt), (14pt, 28pt))
    ]
  )
  #v(10pt)
  #line(length: 100%, stroke: 0.6pt + rgb("#334155"))
  #v(6pt)
  #set text(size: 8.5pt, fill: rgb("#E2E8F0"))
  #grid(
    columns: (1fr, 1fr, 1fr),
    [*Prepared For:* {client_e}],
    [*Date:* {date_e}],
    [*Status:* {status_e}]
  )
]
#v(10pt)

{body}
"##,
            title_e = typst_escape(title),
            sub_e = typst_escape(subtitle),
            client_e = typst_escape(client),
            date_e = typst_escape(date_str),
            status_e = typst_escape(status),
            body = md_to_typst_body(&md_text),
        );
        let dest_pdf = office_dir.join(format!("{output_name}.pdf"));
        let (code, combined) = run_workspace_command(
            ws,
            "/usr/local/bin/typst",
            |scratch| {
                let tp = scratch.join(format!("{output_name}.typ"));
                std::fs::write(&tp, typ_src.as_bytes()).map_err(|e| format!("ERR_TYPST_WRITE: {e}"))?;
                Ok(vec!["compile".into(), tp.to_string_lossy().to_string(), dest_pdf.to_string_lossy().to_string()])
            },
            30,
        )?;
        if code != 0 || !dest_pdf.is_file() {
            return Err(format!("ERR_DOC_PUBLISH: typst exited {code}: {combined}"));
        }
        let bytes = std::fs::read(&dest_pdf).map_err(|e| format!("ERR_OFFICE_READ: {e}"))?;
        receipts.push(format!("pdf: {} ({} bytes, sha256: {})", dest_pdf.display(), bytes.len(), crate::broker::crypto::sha256_hex(&bytes)));
    }

    if formats.iter().any(|f| f == "docx") {
        let html_src = format!(
            r#"<!DOCTYPE html><html><head><meta charset="utf-8"/><style>
body {{ font-family: "Noto Sans", sans-serif; font-size: 10pt; color: #1E293B; line-height: 1.45; }}
.banner {{ background-color: #0F172A; color: #FFFFFF; padding: 16px; margin-bottom: 14px; }}
.kicker {{ color: #C89B3C; font-size: 8.5pt; font-weight: bold; }}
.title {{ font-size: 17pt; font-weight: bold; margin: 4px 0; color: #FFFFFF; }}
.sub {{ font-size: 10pt; color: #CBD5E1; margin-bottom: 8px; }}
.meta {{ font-size: 8.5pt; color: #E2E8F0; border-top: 1px solid #334155; padding-top: 6px; }}
h1 {{ color: #0F172A; font-size: 14pt; }}
h2 {{ color: #0F172A; font-size: 12pt; border-bottom: 1.5px solid #C89B3C; padding-bottom: 2px; }}
h3 {{ color: #1E3A8A; font-size: 10.5pt; }}
table {{ border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 9pt; }}
th {{ background-color: #0F172A; color: #FFFFFF; font-weight: bold; padding: 6px; border: 1px solid #CBD5E1; text-align: left; }}
td {{ padding: 6px; border: 1px solid #CBD5E1; }}
blockquote {{ background-color: #FEF9EE; border-left: 3px solid #C89B3C; padding: 8px 10px; }}
pre.card {{ background-color: #F8FAFC; border: 1px solid #CBD5E1; border-left: 3px solid #C89B3C; padding: 8px; font-family: "Liberation Mono", monospace; font-size: 8.5pt; white-space: pre-wrap; }}
</style></head><body>
<div class="banner">
  <div class="kicker">AIONS • SOVEREIGN AI &amp; WORKFLOW ADVISORY</div>
  <div class="title">{}</div>
  <div class="sub">{}</div>
  <div class="meta"><strong>Prepared For:</strong> {} | <strong>Date:</strong> {} | <strong>Status:</strong> {}</div>
</div>
{}
</body></html>"#,
            xml_esc(title),
            xml_esc(subtitle),
            xml_esc(client),
            xml_esc(date_str),
            xml_esc(status),
            md_to_html_body(&md_text),
        );
        let dest_docx = office_dir.join(format!("{output_name}.docx"));
        let (code, combined) = run_workspace_command(
            ws,
            "/usr/bin/soffice",
            |scratch| {
                let hp = scratch.join(format!("{output_name}.html"));
                let prof = scratch.join("lo-prof");
                std::fs::create_dir_all(&prof).map_err(|e| format!("ERR_OFFICE_TMP: {e}"))?;
                std::fs::write(&hp, html_src.as_bytes()).map_err(|e| format!("ERR_HTML_WRITE: {e}"))?;
                Ok(vec![
                    "--headless".into(),
                    "--norestore".into(),
                    "--nolockcheck".into(),
                    format!("-env:UserInstallation=file://{}", prof.display()),
                    "--infilter=HTML (StarWriter)".into(),
                    "--convert-to".into(),
                    "docx".into(),
                    "--outdir".into(),
                    office_dir.to_string_lossy().to_string(),
                    hp.to_string_lossy().to_string(),
                ])
            },
            40,
        )?;
        if code != 0 || !dest_docx.is_file() {
            return Err(format!("ERR_DOC_PUBLISH: soffice docx exited {code}: {combined}"));
        }
        let bytes = std::fs::read(&dest_docx).map_err(|e| format!("ERR_OFFICE_READ: {e}"))?;
        receipts.push(format!("docx: {} ({} bytes, sha256: {})", dest_docx.display(), bytes.len(), crate::broker::crypto::sha256_hex(&bytes)));
    }

    Ok(receipts.join("\n"))
}

pub fn default_workspace() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}
