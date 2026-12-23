use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::domain::snmp::{
    SnmpOidEntry, SnmpOidEnumValue, SnmpOidIndex, SnmpOidLibraryParseView, SnmpOidLibraryStats,
    SnmpOidLibraryWarning, SnmpOidPollPlan,
};
use crate::error::AppError;

pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_FILES: usize = 8;
pub const MAX_ENTRIES: usize = 1000;
pub const MAX_DEFINITIONS: usize = 20_000;

pub fn parse_files(
    files: &[(String, Vec<u8>)],
    requested_format: &str,
    module_filter: Option<&str>,
    include_non_pollable: bool,
) -> Result<SnmpOidLibraryParseView, AppError> {
    if files.is_empty() || files.len() > MAX_FILES {
        return Err(invalid_file("oid_library_limit_exceeded"));
    }
    let total = files.iter().try_fold(0usize, |sum, (_, bytes)| {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(invalid_file("oid_file_too_large"));
        }
        sum.checked_add(bytes.len())
            .filter(|value| *value <= MAX_TOTAL_BYTES)
            .ok_or_else(|| invalid_file("oid_file_too_large"))
    })?;
    if total == 0 {
        return Err(invalid_file("invalid_oid_library_file"));
    }

    let format = detect_format(files, requested_format)?;
    match format.as_str() {
        "mib" | "smi" => parse_mib(files, &format, module_filter, include_non_pollable),
        "text" | "my" | "json" | "csv" | "tsv" => parse_text(files, &format),
        _ => Err(invalid_file("unsupported_oid_file")),
    }
}

fn invalid_file(code: &'static str) -> AppError {
    AppError::BadRequest(code.to_string())
}

fn detect_format(files: &[(String, Vec<u8>)], requested: &str) -> Result<String, AppError> {
    let requested = requested.trim().to_ascii_lowercase();
    if matches!(requested.as_str(), "xlsx" | "xls") {
        return Err(invalid_file("unsupported_oid_file"));
    }
    if !matches!(
        requested.as_str(),
        "" | "auto" | "text" | "my" | "mib" | "smi" | "json" | "csv" | "tsv"
    ) {
        return Err(invalid_file("unsupported_oid_file"));
    }
    if !requested.is_empty() && requested != "auto" {
        return Ok(requested);
    }
    let extension = files.first().and_then(|(name, _)| {
        name.rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
    });
    if matches!(extension.as_deref(), Some("mib")) {
        return Ok("mib".to_string());
    }
    if matches!(extension.as_deref(), Some("smi")) {
        return Ok("smi".to_string());
    }
    if matches!(extension.as_deref(), Some("my")) {
        return Ok("my".to_string());
    }
    if matches!(extension.as_deref(), Some("csv")) {
        return Ok("csv".to_string());
    }
    if matches!(extension.as_deref(), Some("tsv")) {
        return Ok("tsv".to_string());
    }
    Ok("text".to_string())
}

fn decode_text(bytes: &[u8], format: &str) -> Result<String, AppError> {
    if bytes.iter().any(|byte| {
        *byte == 0 || (*byte < 0x09 && *byte != b'\n' && *byte != b'\r' && *byte != b'\t')
    }) {
        return Err(invalid_file(if format == "my" {
            "oid_library_encrypted_or_binary"
        } else {
            "invalid_oid_library_file"
        }));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        invalid_file(if format == "my" {
            "oid_library_encrypted_or_binary"
        } else {
            "invalid_oid_library_file"
        })
    })?;
    Ok(text.trim_start_matches('\u{feff}').to_string())
}

fn parse_text(
    files: &[(String, Vec<u8>)],
    format: &str,
) -> Result<SnmpOidLibraryParseView, AppError> {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    for (filename, bytes) in files {
        let text = decode_text(bytes, format)?;
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') {
            let value: Value = serde_json::from_str(trimmed)
                .map_err(|_| invalid_file("invalid_oid_library_file"))?;
            let object = value
                .as_object()
                .ok_or_else(|| invalid_file("invalid_oid_library_file"))?;
            for (key, value) in object {
                let oid = value
                    .as_str()
                    .ok_or_else(|| invalid_file("invalid_oid_library_file"))?;
                entries.push(simple_entry(key, oid, "text"));
            }
            continue;
        }
        for (line_index, raw_line) in text.lines().enumerate() {
            let line = raw_line
                .split_once('#')
                .map_or(raw_line, |(head, _)| head)
                .trim();
            if line.is_empty() {
                continue;
            }
            let pair = line
                .split_once('=')
                .or_else(|| line.split_once(':'))
                .or_else(|| {
                    let delimiter = if format == "tsv"
                        || filename.to_ascii_lowercase().ends_with(".tsv")
                    {
                        '\t'
                    } else if format == "csv" || filename.to_ascii_lowercase().ends_with(".csv") {
                        ','
                    } else {
                        ' '
                    };
                    line.split_once(delimiter)
                });
            let Some((key, oid)) = pair else {
                warnings.push(SnmpOidLibraryWarning {
                    code: "invalid_line".to_string(),
                    message: "无法识别名称和 OID".to_string(),
                    line: Some(line_index + 1),
                    key: None,
                });
                continue;
            };
            let key = key.trim().trim_matches('"');
            let oid = oid.trim().trim_matches('"');
            if key.is_empty() || oid.is_empty() || !is_numeric_oid(oid) {
                warnings.push(SnmpOidLibraryWarning {
                    code: "invalid_oid".to_string(),
                    message: "OID 必须为数字点分格式".to_string(),
                    line: Some(line_index + 1),
                    key: (!key.is_empty()).then(|| key.to_string()),
                });
                continue;
            }
            entries.push(simple_entry(key, oid, format));
        }
    }
    finish(format, entries, warnings)
}

fn simple_entry(key: &str, oid: &str, format: &str) -> SnmpOidEntry {
    let oid = oid.trim_start_matches('.').to_string();
    SnmpOidEntry {
        key: key.trim().to_string(),
        oid: oid.clone(),
        kind: "scalar".to_string(),
        module: String::new(),
        syntax: String::new(),
        textual_convention: String::new(),
        units: String::new(),
        description: String::new(),
        status: "current".to_string(),
        access: "read-only".to_string(),
        indexes: Vec::new(),
        augments: String::new(),
        enums: Vec::new(),
        poll_plan: Some(SnmpOidPollPlan {
            mode: "get".to_string(),
            oid: if format == "mib" || format == "smi" {
                format!("{oid}.0")
            } else {
                oid
            },
            value_type: "text".to_string(),
            preprocessing: String::new(),
            value_map: BTreeMap::new(),
        }),
    }
}

fn parse_mib(
    files: &[(String, Vec<u8>)],
    format: &str,
    module_filter: Option<&str>,
    include_non_pollable: bool,
) -> Result<SnmpOidLibraryParseView, AppError> {
    let mut all = String::new();
    for (_, bytes) in files {
        all.push_str(&decode_text(bytes, format)?);
        all.push('\n');
    }
    if !all.contains("DEFINITIONS") || !all.contains("BEGIN") {
        return Err(invalid_file("invalid_oid_library_file"));
    }
    if all.match_indices("::=").count() > MAX_DEFINITIONS {
        return Err(invalid_file("oid_library_limit_exceeded"));
    }
    let module = all
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    let mut symbols: BTreeMap<String, String> = BTreeMap::from([
        ("iso".to_string(), "1".to_string()),
        ("org".to_string(), "1.3".to_string()),
        ("dod".to_string(), "1.3.6".to_string()),
        ("internet".to_string(), "1.3.6.1".to_string()),
        ("directory".to_string(), "1.3.6.1.1".to_string()),
        ("mgmt".to_string(), "1.3.6.1.2".to_string()),
        ("mib-2".to_string(), "1.3.6.1.2.1".to_string()),
        ("private".to_string(), "1.3.6.1.4".to_string()),
        ("enterprises".to_string(), "1.3.6.1.4.1".to_string()),
    ]);
    for _ in 0..8 {
        let mut changed = false;
        for line in all.lines() {
            if let Some((name, rhs)) = line.split_once("::=") {
                let name = name.split_whitespace().next().unwrap_or_default();
                if !symbols.contains_key(name)
                    && let Some(oid) = resolve_oid_expression(rhs.trim(), &symbols)
                {
                    symbols.insert(name.to_string(), oid);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let lines: Vec<&str> = all.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if !line.contains("OBJECT-TYPE") {
            i += 1;
            continue;
        }
        let key = line
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        let start = i + 1;
        let mut block = String::new();
        while i < lines.len() {
            block.push_str(lines[i]);
            block.push('\n');
            if lines[i].contains("::=") {
                break;
            }
            i += 1;
        }
        let Some(oid) = block
            .split_once("::=")
            .and_then(|(_, rhs)| resolve_oid_expression(rhs.trim(), &symbols))
        else {
            warnings.push(SnmpOidLibraryWarning {
                code: "oid_library_dependency_unresolved".to_string(),
                message: "无法解析对象的数字 OID".to_string(),
                line: Some(start),
                key: Some(key),
            });
            i += 1;
            continue;
        };
        let syntax = field_value(&block, "SYNTAX");
        let units = field_value(&block, "UNITS");
        let status = field_value(&block, "STATUS").to_ascii_lowercase();
        let access = field_value(&block, "MAX-ACCESS");
        let description = quoted_field(&block, "DESCRIPTION");
        let augments = field_value(&block, "AUGMENTS");
        let indexes = parse_indexes(&block);
        let enums = parse_enums(&syntax);
        let kind = if !indexes.is_empty() || block.contains("AUGMENTS") {
            "column"
        } else if access == "not-accessible" {
            "table"
        } else {
            "scalar"
        };
        let pollable = include_non_pollable || (access != "not-accessible" && status != "obsolete");
        let oid = oid.trim_start_matches('.').to_string();
        let poll_plan = pollable.then(|| SnmpOidPollPlan {
            mode: if kind == "column" {
                "walk".to_string()
            } else {
                "get".to_string()
            },
            oid: if kind == "column" {
                oid.clone()
            } else {
                format!("{oid}.0")
            },
            value_type: infer_value_type(&syntax).to_string(),
            preprocessing: String::new(),
            value_map: enums
                .iter()
                .map(|entry| (entry.value.to_string(), entry.label.clone()))
                .collect(),
        });
        entries.push(SnmpOidEntry {
            key,
            oid,
            kind: kind.to_string(),
            module: module.clone(),
            syntax: syntax.clone(),
            textual_convention: syntax,
            units,
            description,
            status,
            access,
            indexes,
            augments,
            enums,
            poll_plan,
        });
        i += 1;
    }
    if let Some(module_filter) = module_filter
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        entries.retain(|entry| entry.module == module_filter);
    }
    finish(format, entries, warnings)
}

fn finish(
    format: &str,
    entries: Vec<SnmpOidEntry>,
    mut warnings: Vec<SnmpOidLibraryWarning>,
) -> Result<SnmpOidLibraryParseView, AppError> {
    let mut seen = BTreeSet::new();
    let mut accepted = Vec::new();
    for entry in entries {
        if !valid_key(&entry.key) || !is_numeric_oid(&entry.oid) {
            warnings.push(SnmpOidLibraryWarning {
                code: "invalid_entry".to_string(),
                message: "名称或 OID 不符合导入约束".to_string(),
                line: None,
                key: Some(entry.key),
            });
            continue;
        }
        if !seen.insert(entry.key.clone()) {
            warnings.push(SnmpOidLibraryWarning {
                code: "duplicate_key".to_string(),
                message: "重复名称，后出现的条目覆盖前一条".to_string(),
                line: None,
                key: Some(entry.key.clone()),
            });
            accepted.retain(|item: &SnmpOidEntry| item.key != entry.key);
        }
        accepted.push(entry);
        if accepted.len() > MAX_ENTRIES {
            return Err(invalid_file("oid_library_limit_exceeded"));
        }
    }
    let oids = accepted
        .iter()
        .filter_map(|entry| {
            entry
                .poll_plan
                .as_ref()
                .map(|plan| (entry.key.clone(), plan.oid.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let stats = SnmpOidLibraryStats {
        parsed: accepted.len()
            + warnings
                .iter()
                .filter(|warning| warning.code == "invalid_entry")
                .count(),
        accepted: accepted.len(),
        skipped: warnings.len(),
    };
    Ok(SnmpOidLibraryParseView {
        format: format.to_string(),
        entries: accepted,
        oids,
        warnings,
        stats,
    })
}

fn valid_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

fn is_numeric_oid(value: &str) -> bool {
    let value = value.trim().trim_start_matches('.');
    !value.is_empty()
        && value
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
}

fn resolve_oid_expression(expression: &str, symbols: &BTreeMap<String, String>) -> Option<String> {
    let expression = expression.split_whitespace().collect::<Vec<_>>().join(" ");
    let inner = expression.strip_prefix('{')?.split('}').next()?.trim();
    let parts = inner.split_whitespace().collect::<Vec<_>>();
    let first = *parts.first()?;

    // MIB modules commonly annotate every arc (`iso(1) org(3) ...`). In that form
    // the labels are the complete path and no symbol table lookup is required.
    if first.contains('(') {
        let arcs = parts
            .iter()
            .map(|part| parse_annotated_arc(part))
            .collect::<Option<Vec<_>>>()?;
        return Some(
            arcs.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join("."),
        );
    }

    let prefix = if is_numeric_oid(first) {
        first.trim_start_matches('.').to_string()
    } else {
        symbols.get(first)?.clone()
    };
    let suffix = parts[1..]
        .iter()
        .map(|part| parse_annotated_arc(part))
        .collect::<Option<Vec<_>>>()?;
    if suffix.is_empty() {
        return Some(prefix);
    }
    Some(format!(
        "{prefix}.{}",
        suffix
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    ))
}

fn parse_annotated_arc(token: &str) -> Option<u32> {
    if let Ok(value) = token.parse::<u32>() {
        return Some(value);
    }
    let (_, value) = token.split_once('(')?;
    value.strip_suffix(')')?.parse::<u32>().ok()
}

fn field_value(block: &str, field: &str) -> String {
    block
        .lines()
        .find_map(|line| line.trim().strip_prefix(field).map(str::trim))
        .and_then(|value| value.split_whitespace().next())
        .unwrap_or_default()
        .trim_matches(',')
        .to_string()
}

fn quoted_field(block: &str, field: &str) -> String {
    let Some(start) = block.find(field) else {
        return String::new();
    };
    let rest = &block[start..];
    let Some(open) = rest.find('"') else {
        return String::new();
    };
    let Some(close) = rest[open + 1..].find('"') else {
        return String::new();
    };
    rest[open + 1..open + 1 + close].replace("\\\"", "\"")
}

fn parse_indexes(block: &str) -> Vec<SnmpOidIndex> {
    let Some(start) = block.find("INDEX") else {
        return Vec::new();
    };
    let rest = &block[start..];
    let Some(open) = rest.find('{') else {
        return Vec::new();
    };
    let Some(close) = rest[open + 1..].find('}') else {
        return Vec::new();
    };
    rest[open + 1..open + 1 + close]
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|name| SnmpOidIndex {
            name: name.to_string(),
            ..Default::default()
        })
        .collect()
}

fn parse_enums(syntax: &str) -> Vec<SnmpOidEnumValue> {
    let Some(open) = syntax.find('{') else {
        return Vec::new();
    };
    let Some(close) = syntax[open + 1..].find('}') else {
        return Vec::new();
    };
    syntax[open + 1..open + 1 + close]
        .split(',')
        .filter_map(|part| {
            let (label, value) = part.trim().rsplit_once('(')?;
            Some(SnmpOidEnumValue {
                value: value.trim_end_matches(')').trim().parse().ok()?,
                label: label.trim().to_string(),
            })
        })
        .collect()
}

fn infer_value_type(syntax: &str) -> &'static str {
    let normalized = syntax.to_ascii_lowercase();
    if normalized.contains("counter")
        || normalized.contains("gauge")
        || normalized.contains("integer")
    {
        "numeric"
    } else if normalized.contains("real") || normalized.contains("float") {
        "float"
    } else {
        "text"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_text_and_bom() {
        let files = vec![(
            "sample.txt".to_string(),
            b"\xEF\xBB\xBFsysName=1.3.6.1.2.1.1.5.0\n# comment".to_vec(),
        )];
        let result = parse_files(&files, "auto", None, false).expect("parse");
        assert_eq!(result.oids["sysName"], "1.3.6.1.2.1.1.5.0");
    }

    #[test]
    fn rejects_binary_my() {
        let files = vec![("sample.my".to_string(), vec![0, 1, 2])];
        let error = parse_files(&files, "auto", None, false).expect_err("binary must fail");
        assert!(
            error
                .to_string()
                .contains("oid_library_encrypted_or_binary")
        );
    }

    #[test]
    fn parses_simple_mib_scalar() {
        let mib = b"TEST-MIB DEFINITIONS ::= BEGIN\nfoo OBJECT IDENTIFIER ::= { iso 3 }\nbar OBJECT-TYPE\n SYNTAX INTEGER { up(1), down(2) }\n MAX-ACCESS read-only\n STATUS current\n ::= { foo 7 }\nEND";
        let files = vec![("sample.mib".to_string(), mib.to_vec())];
        let result = parse_files(&files, "mib", None, false).expect("parse");
        assert!(result.entries.iter().any(|entry| entry.key == "bar"));
    }

    #[test]
    fn resolves_annotated_mib_arcs_and_module_filter() {
        let mib = b"TEST-MIB DEFINITIONS ::= BEGIN\nroot OBJECT IDENTIFIER ::= { iso(1) org(3) dod(6) 1 }\nfoo OBJECT-TYPE\n SYNTAX DisplayString\n MAX-ACCESS read-only\n STATUS current\n ::= { root 5 }\nEND";
        let files = vec![("sample.mib".to_string(), mib.to_vec())];
        let result = parse_files(&files, "mib", Some("TEST-MIB"), false).expect("parse");
        assert_eq!(result.entries[0].oid, "1.3.6.1.5");
        assert_eq!(
            result.entries[0]
                .poll_plan
                .as_ref()
                .map(|plan| plan.oid.as_str()),
            Some("1.3.6.1.5.0")
        );
    }
}
