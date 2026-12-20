//! L3 differential conformance: cross-boundary provenance parsers modeled in
//! Lean 4 (`lean/TestVectors.lean`, regenerated and diffed in Linux CI) must
//! match shipped Rust `parse_forge_comment` and `parse_patch_headers`
//! exactly, so the proved models cannot drift from the code.

include!("../tools/require_nextest.rs");

use jj_bolt::boundaries::{parse_forge_comment, parse_patch_headers};
use std::fs;

fn unescape(s: &str) -> Vec<u8> {
    let inner = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')).expect("quoted string");
    let mut out = Vec::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next().expect("escape") {
                'n' => out.push(b'\n'),
                'r' => out.push(b'\r'),
                't' => out.push(b'\t'),
                'v' => out.push(0x0b),
                '\\' => out.push(b'\\'),
                '"' => out.push(b'"'),
                other => panic!("unsupported escape \\{other}"),
            }
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

fn format_expected_prov(p: &jj_bolt::boundaries::ExpectedProvenance) -> String {
    // Digests in the parsed version's display form: 64-hex for v1, `b3:<52-crockford>` for v2.
    let v = p.version;
    let ps = if p.parent_b3s.is_empty() { "-".to_owned() } else { p.parent_b3s.iter().map(|d| v.display(d)).collect::<Vec<_>>().join(",") };
    format!("OK {} {} {ps}", v.display(&p.commit_b3), v.display(&p.tree_b3))
}

#[test]
fn lean_model_boundaries_match_rust() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/lean/test-vectors.txt");
    let text = fs::read_to_string(path).expect("lean/test-vectors.txt (generate: cd lean && lake env lean --run TestVectors.lean > test-vectors.txt)");
    let mut forge_cases = 0usize;
    let mut patch_cases = 0usize;
    let mut id = String::new();
    let mut raw: Vec<u8> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("FORGE_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("PATCH_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("RAW ") {
            raw = unescape(rest);
        } else if let Some(rest) = line.strip_prefix("FORGE_EXPECTED ") {
            let md = std::str::from_utf8(&raw).expect("UTF-8 forge markdown");
            let actual = match parse_forge_comment(md) {
                Err(_) => "ERR".to_owned(),
                Ok(p) => format_expected_prov(&p),
            };
            assert_eq!(actual, rest, "L3 forge case {id}: Lean model and Rust parse_forge_comment disagree");
            forge_cases += 1;
        } else if let Some(rest) = line.strip_prefix("PATCH_EXPECTED ") {
            let mbox = std::str::from_utf8(&raw).expect("UTF-8 patch mbox");
            let actual = match parse_patch_headers(mbox) {
                Err(_) => "ERR".to_owned(),
                Ok(p) => format_expected_prov(&p),
            };
            assert_eq!(actual, rest, "L3 patch case {id}: Lean model and Rust parse_patch_headers disagree");
            patch_cases += 1;
        }
    }
    assert_eq!(forge_cases, 25, "expected all 25 Lean L3 forge comment cases");
    assert_eq!(patch_cases, 22, "expected all 22 Lean L3 patch header cases");
}
