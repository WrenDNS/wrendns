// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; design `docs/design/cmdb-companion.md` section 3.5) - the file import:
//! JSON lines (one observation a line) or CSV with a column map. Both build records that go
//! through the same door as `POST /api/v1/observations` ([`crate::ingest::Channel::Post`]), so a
//! file meets the same refusals (`outbound` and `echo_of`, a first-party `source_system`) and the
//! same normalisation as a record from an external system.

use serde_json::{Map, Value, json};

/// How a CSV file's columns map to the record's fields: `field -> column header`.
#[derive(Debug, Clone, Default)]
pub struct ColumnMap(pub Vec<(String, String)>);

/// The fields a CSV column can fill.
pub const CSV_FIELDS: &[&str] = &[
    "record_id",
    "name",
    "mac",
    "serial",
    "fqdn",
    "manufacturer",
    "model",
    "os_name",
    "os_version",
    "class",
    "category",
    "location",
    "site",
];

impl ColumnMap {
    /// Parses `field:column,field:column`; `record_id:id` is the default for a missing
    /// `record_id`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut out = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (f, c) = part
                .split_once(':')
                .ok_or_else(|| format!("`{part}` is not field:column"))?;
            if !CSV_FIELDS.contains(&f) {
                return Err(format!(
                    "`{f}` is not a field a column can fill ({})",
                    CSV_FIELDS.join(", ")
                ));
            }
            out.push((f.to_owned(), c.to_owned()));
        }
        if !out.iter().any(|(f, _)| f == "record_id") {
            out.push(("record_id".to_owned(), "id".to_owned()));
        }
        Ok(Self(out))
    }
}

/// What an import is told about its file.
#[derive(Debug, Clone)]
pub struct Options {
    /// `external_<name>` or `import`.
    pub source_system: String,
    /// The source instance name (`site-a`).
    pub source_instance: String,
    /// The window width, in seconds, of the records a CSV makes.
    pub window_secs: i64,
    /// Whether a CSV serial is identity-bearing (default: no, an asset serial).
    pub identity_serials: bool,
    pub now_ms: i64,
}

/// Splits CSV (RFC 4180: quoted fields, doubled quotes, CRLF or LF) into rows.
pub fn csv_rows(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            }
            (false, '"') if field.is_empty() => quoted = true,
            (false, ',') => row.push(std::mem::take(&mut field)),
            (false, '\r') => {}
            (false, '\n') => {
                row.push(std::mem::take(&mut field));
                if row.len() == 1 && row[0].is_empty() {
                    row.clear();
                } else {
                    rows.push(std::mem::take(&mut row));
                }
            }
            (_, _) => field.push(c),
        }
    }
    if quoted {
        // Everything after the opening quote would be one cell: that is a broken file, not data.
        return Err(format!(
            "a quoted cell is never closed (it opens in row {})",
            rows.len() + 1
        ));
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// What a CSV file made.
#[derive(Debug, Clone, Default)]
pub struct CsvRecords {
    pub records: Vec<Value>,
    /// Rows with no record id, skipped.
    pub skipped: usize,
    /// Record ids that appear on more than one row (the rows make the same observation, so only
    /// the first is stored; the caller is told).
    pub duplicates: Vec<String>,
}

/// The records of a CSV file as JSON, one per data row; a row with no record id is skipped and
/// counted in the second value.
pub fn csv_records(text: &str, map: &ColumnMap, o: &Options) -> Result<CsvRecords, String> {
    let rows = csv_rows(text)?;
    let Some((head, data)) = rows.split_first() else {
        return Err("the file is empty".into());
    };
    let col = |field: &str| -> Option<usize> {
        let name = &map.0.iter().find(|(f, _)| f == field)?.1;
        head.iter().position(|h| h.trim() == name)
    };
    let Some(id_col) = col("record_id") else {
        return Err("the column for record_id is not in the file's header".into());
    };
    for (f, c) in &map.0 {
        if col(f).is_none() && f != "record_id" {
            return Err(format!(
                "the column `{c}` (for {f}) is not in the file's header"
            ));
        }
    }
    let now_s = o.now_ms / 1000;
    let window = now_s - now_s.rem_euclid(o.window_secs.max(60));
    let mut out = Vec::new();
    let mut skipped = 0;
    let mut seen_ids = std::collections::HashSet::new();
    let mut duplicates: Vec<String> = Vec::new();
    for r in data {
        let get = |f: &str| {
            col(f)
                .and_then(|i| r.get(i))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        };
        let Some(id) = r.get(id_col).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            skipped += 1;
            continue;
        };
        if !seen_ids.insert(id.to_owned()) && !duplicates.iter().any(|d| d == id) {
            duplicates.push(id.to_owned());
        }
        let mut m = Map::new();
        m.insert("schema".into(), json!("wrendns.observation/1"));
        m.insert("source_system".into(), json!(o.source_system));
        m.insert("source_instance".into(), json!(o.source_instance));
        m.insert("collector".into(), json!("file-import"));
        m.insert("source_record_id".into(), json!(id));
        m.insert("observed_at".into(), json!(o.now_ms));
        m.insert("window".into(), json!(window));
        m.insert("kind".into(), json!("full"));
        for (f, key) in [
            ("name", "name"),
            ("fqdn", "fqdn"),
            ("manufacturer", "manufacturer"),
            ("model", "model"),
            ("os_name", "os_name"),
            ("os_version", "os_version"),
            ("class", "ci_class"),
            ("category", "ci_category"),
            ("location", "location"),
        ] {
            if let Some(v) = get(f) {
                m.insert(key.into(), json!(v));
            }
        }
        if let Some(v) = get("mac") {
            // A cell may hold several, separated by `;` or space.
            let macs: Vec<&str> = v.split([';', ' ']).filter(|s| !s.is_empty()).collect();
            m.insert("macs".into(), json!(macs));
        }
        if let Some(v) = get("serial") {
            let rank = if o.identity_serials {
                "identity"
            } else {
                "asset"
            };
            m.insert(
                "serials".into(),
                json!([{"value": v, "rank": rank, "role": "unknown"}]),
            );
        }
        if let Some(v) = get("site") {
            m.insert("attrs".into(), json!({"site": v}));
        }
        out.push(Value::Object(m));
    }
    Ok(CsvRecords {
        records: out,
        skipped,
        duplicates,
    })
}

/// The records of a JSON lines file: one JSON object a line; a line that does not parse is an
/// error naming its number. Blank lines are skipped.
pub fn jsonl_records(text: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        out.push(serde_json::from_str(line).map_err(|e| format!("line {}: {e}", n + 1))?);
    }
    Ok(out)
}
