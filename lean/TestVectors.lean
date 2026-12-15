import JjBolt.ForgeComment
import JjBolt.PatchHeaders

/-!
# L3 Differential Conformance Vectors (`jj-bolt`)

Generates `lean/test-vectors.txt`: 25 differential conformance cases
(13 Markdown `<!-- bolt:v1 ... -->` forge comment cases + 12 UTF-8 RFC 5322
`X-Bolt-*` email patch header cases). The Rust test `tests/lean_conformance.rs`
runs shipped `parse_forge_comment` and `parse_patch_headers` on each case and
requires exact parity with the Lean models; Linux CI regenerates the golden
file and diffs it so the proved models cannot drift from shipped Rust.

Regenerate with: `cd lean && lake env lean --run TestVectors.lean > test-vectors.txt`
-/

namespace JjBolt.L3

def cHex : String := "1111111111111111111111111111111111111111111111111111111111111111"
def tHex : String := "2222222222222222222222222222222222222222222222222222222222222222"
def pHex1 : String := "3333333333333333333333333333333333333333333333333333333333333333"
def pHex2 : String := "4444444444444444444444444444444444444444444444444444444444444444"

def esc (s : String) : String :=
  "\"" ++ (((((s.replace "\\" "\\\\").replace "\"" "\\\"").replace "\n" "\\n").replace "\r" "\\r").replace "\t" "\\t").replace "\x0b" "\\v" ++ "\""

structure ForgeCase where
  id : String
  md : String

def forgeCases : List ForgeCase := [
  ⟨"valid_root_commit",
    "PR description\n\n<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none -->\n"⟩,
  ⟨"valid_two_parents_with_unrelated_comment",
    "<!-- unrelated note -->\n<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=" ++ pHex1 ++ "," ++ pHex2 ++ " -->\n"⟩,
  ⟨"valid_duplicate_identical_comments",
    "<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none -->\n"
    ++ "<!-- bolt:v1 tree=" ++ tHex ++ " parents=none commit=" ++ cHex ++ " -->\n"⟩,
  ⟨"valid_ignores_bolt_v1_prefix_without_ws",
    "<!-- bolt:v10 ignored -->\n<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none -->\n"⟩,
  ⟨"valid_ascii_vertical_tab_ws",
    "<!--\x0bbolt:v1\x0bcommit=" ++ cHex ++ "\x0btree=" ++ tHex ++ "\x0bparents=none\x0b-->\n"⟩,
  ⟨"empty_markdown_rejected", ""⟩,
  ⟨"unterminated_html_comment_rejected",
    "<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none -->\n<!-- trailing open"⟩,
  ⟨"conflicting_comments_rejected",
    "<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none -->\n"
    ++ "<!-- bolt:v1 commit=" ++ pHex1 ++ " tree=" ++ tHex ++ " parents=none -->\n"⟩,
  ⟨"dup_commit_field_rejected",
    "<!-- bolt:v1 commit=" ++ cHex ++ " commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none -->"⟩,
  ⟨"dup_tree_field_rejected",
    "<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " tree=" ++ tHex ++ " parents=none -->"⟩,
  ⟨"unknown_field_rejected",
    "<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " parents=none extra=foo -->"⟩,
  ⟨"missing_parents_field_rejected",
    "<!-- bolt:v1 commit=" ++ cHex ++ " tree=" ++ tHex ++ " -->"⟩,
  ⟨"uppercase_hex_rejected",
    "<!-- bolt:v1 commit=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA tree=" ++ tHex ++ " parents=none -->"⟩
]

def emitForge (c : ForgeCase) : String :=
  let verdict :=
    match JjBolt.ForgeComment.parseForgeComment c.md with
    | .error _ => "ERR"
    | .ok p =>
      let ps := if p.parentB3s.isEmpty then "-" else String.intercalate "," p.parentB3s
      "OK " ++ p.commitB3 ++ " " ++ p.treeB3 ++ " " ++ ps
  "FORGE_CASE " ++ c.id ++ "\n"
    ++ "RAW " ++ esc c.md ++ "\n"
    ++ "FORGE_EXPECTED " ++ verdict ++ "\n"

structure PatchCase where
  id : String
  mbox : String

def patchCases : List PatchCase := [
  ⟨"valid_folded_root",
    "From: Alice <alice@example.org>\nX-Bolt-Version: 1\nX-Bolt-Commit: blake3\n " ++ cHex ++ "\nX-Bolt-Tree: blake3\n " ++ tHex ++ "\n\nbody\n"⟩,
  ⟨"valid_crlf_case_insensitive_two_parents",
    "x-bolt-version: 1\r\nx-bolt-commit: blake3 " ++ cHex ++ "\r\nX-BOLT-TREE: blake3\r\n\t" ++ tHex ++ "\r\n"
    ++ "X-Bolt-Parent: blake3 " ++ pHex1 ++ "\r\nX-Bolt-Parent: blake3 " ++ pHex2 ++ "\r\n\r\npatch diff\r\n"⟩,
  ⟨"body_spoof_after_blank_line_ignored",
    "X-Bolt-Version: 1\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"
    ++ "X-Bolt-Version: 99\nX-Bolt-Commit: blake3 " ++ pHex1 ++ "\nX-Bolt-Tree: blake3 " ++ pHex2 ++ "\n"⟩,
  ⟨"body_only_headers_rejected",
    "From: Alice <alice@example.org>\n\nX-Bolt-Version: 1\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n"⟩,
  ⟨"leading_continuation_space_rejected",
    " folded-first-line\nX-Bolt-Version: 1\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩,
  ⟨"leading_continuation_tab_rejected",
    "\tfolded-first-line\nX-Bolt-Version: 1\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩,
  ⟨"missing_version_rejected",
    "X-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩,
  ⟨"bad_version_rejected",
    "X-Bolt-Version: 2\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩,
  ⟨"dup_commit_header_rejected",
    "X-Bolt-Version: 1\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩,
  ⟨"dup_tree_header_rejected",
    "X-Bolt-Version: 1\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\nX-Bolt-Tree: blake3 " ++ pHex1 ++ "\n\n"⟩,
  ⟨"missing_blake3_prefix_rejected",
    "X-Bolt-Version: 1\nX-Bolt-Commit: " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩,
  ⟨"unknown_x_bolt_header_ignored",
    "X-Bolt-Version: 1\nX-Bolt-Future: ignored\nX-Bolt-Commit: blake3 " ++ cHex ++ "\nX-Bolt-Tree: blake3 " ++ tHex ++ "\n\n"⟩
]

def emitPatch (c : PatchCase) : String :=
  let verdict :=
    match JjBolt.PatchHeaders.parsePatchHeaders c.mbox with
    | .error _ => "ERR"
    | .ok p =>
      let ps := if p.parentB3s.isEmpty then "-" else String.intercalate "," p.parentB3s
      "OK " ++ p.commitB3 ++ " " ++ p.treeB3 ++ " " ++ ps
  "PATCH_CASE " ++ c.id ++ "\n"
    ++ "RAW " ++ esc c.mbox ++ "\n"
    ++ "PATCH_EXPECTED " ++ verdict ++ "\n"

def main : IO Unit := do
  IO.print (String.join (forgeCases.map emitForge))
  IO.print (String.join (patchCases.map emitPatch))

end JjBolt.L3

def main : IO Unit := JjBolt.L3.main
