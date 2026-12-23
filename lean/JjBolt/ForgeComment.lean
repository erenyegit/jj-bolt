/-!
# Cross-Boundary Forge Markdown Comment Model (`src/boundaries.rs`)

Machine-checked Lean 4 proofs of `jj-bolt`'s hidden Markdown PR provenance
comment (`<!-- bolt:v2 commit=b3:<52-crockford> tree=b3:<52-crockford>
parents=<none|csv> -->`, and the read-only legacy
`<!-- bolt:v1 commit=<64-hex> tree=<64-hex> parents=<none|csv> -->`)
formatter and fail-closed parser (`src/boundaries.rs::{format_forge_comment,
parse_forge_comment}`), differential-tested against shipped Rust via L3
conformance vectors (`TestVectors.lean` / `tests/lean_conformance.rs`):

1. **Unterminated HTML comment fail-closed (`scanBoltComments_rejects_unterminated`,
   `parseForgeComment_rejects_empty`):** empty text fails closed, and at any
   scanner step where `<!--` has no matching `-->`, `scanBoltCommentsFuel` fails
   closed.
2. **Duplicate & unknown field rejection (`parseBodyTokens_rejects_dup_commit`,
   `parseBodyTokens_rejects_unknown_field`):** repeated `commit=` or unknown
   `k=v` fields fail closed.
3. **Conflicting multi-comment rejection
   (`mergeParsedComments_rejects_conflict`):** two distinct valid `bolt:v1` /
   `bolt:v2` comment bodies in the scanned sequence always fail closed
   (matching `tools/controls.py`), including a `bolt:v1` and a `bolt:v2`
   comment side by side.
4. **Strict digest encodings (`isValidB3Chars_rejects_other_tail`,
   `isValidB3Chars_rejects_hex`):** a `b3:` digest must end in `1` or `h` (format
   number 1 in the four trailing bits, as in git-bolt's `b31`), so a digest of
   git-bolt 5, which ends in `0` or `g`, is rejected, and a 64-hex v1 digest is
   never a valid v2 digest.
-/

namespace JjBolt.ForgeComment

structure Provenance where
  commitB3 : String
  treeB3 : String
  parentB3s : List String
deriving DecidableEq, Repr

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isValidDigest (s : String) : Bool :=
  s.toList.length == 64 && s.toList.all isLowerHexChar

/-- Digest family a comment carries: `bolt:v1` (legacy H1, 64 lowercase hex) or
    `bolt:v2` (git-bolt 6's `b31`, `b3:` + 52 lowercase Crockford Base32). -/
inductive Version where
  | v1
  | v2
deriving DecidableEq, Repr

def crockfordAlphabet : List Char := "0123456789abcdefghjkmnpqrstvwxyz".toList

def isCrockfordChar (c : Char) : Bool := crockfordAlphabet.contains c

/-- `b3:` + 52 lowercase Crockford Base32 characters whose 4 trailing bits are the
    format number 1 (last character `1` or `h`), matching `BoundaryVersion::parse_digest`. -/
def isValidB3Chars : List Char → Bool
  | 'b' :: '3' :: ':' :: rest =>
    rest.length == 52 && rest.all isCrockfordChar && (rest.getLast? == some '1' || rest.getLast? == some 'h')
  | _ => false

def isValidB3 (s : String) : Bool := isValidB3Chars s.toList

def isValidDigestIn : Version → String → Bool
  | .v1, s => isValidDigest s
  | .v2, s => isValidB3 s

def ValidProvenance (ver : Version) (p : Provenance) : Prop :=
  isValidDigestIn ver p.commitB3 = true ∧
  isValidDigestIn ver p.treeB3 = true ∧
  (∀ d ∈ p.parentB3s, isValidDigestIn ver d = true)

/-- Complete ASCII whitespace set matching Rust `char::is_whitespace` on ASCII
    (`SP`, `HT`, `LF`, `VT`, `FF`, `CR`). Non-ASCII Unicode whitespace is outside
    this model. -/
def isAsciiWs (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\x0b' || c == '\x0c' || c == '\r'

def splitWsGo : List Char → List Char → List String
  | [], [] => []
  | [], cur => [String.ofList cur.reverse]
  | c :: cs, cur =>
    if isAsciiWs c then
      if cur.isEmpty then splitWsGo cs []
      else String.ofList cur.reverse :: splitWsGo cs []
    else
      splitWsGo cs (c :: cur)

def splitWs (s : String) : List String :=
  splitWsGo s.toList []

def trimCharsLeft : List Char → List Char
  | [] => []
  | c :: cs => if isAsciiWs c then trimCharsLeft cs else c :: cs

def trimChars (cs : List Char) : List Char :=
  (trimCharsLeft (trimCharsLeft cs).reverse).reverse

def splitOnceEqGo : List Char → List Char → Option (String × String)
  | [], _ => none
  | c :: cs, acc =>
    if c == '=' then some (String.ofList acc.reverse, String.ofList cs)
    else splitOnceEqGo cs (c :: acc)

def splitOnceEq (s : String) : Option (String × String) :=
  splitOnceEqGo s.toList []

def splitCommaGo : List Char → List Char → List String
  | [], cur => [String.ofList cur.reverse]
  | c :: cs, cur =>
    if c == ',' then String.ofList cur.reverse :: splitCommaGo cs []
    else splitCommaGo cs (c :: cur)

def splitCommas (s : String) : List String :=
  splitCommaGo s.toList []

/-- Find first index of `pat` inside `cs` and return `(before, after)`. -/
def findSublistGo (pat : List Char) : List Char → List Char → Option (List Char × List Char)
  | [], _ => none
  | c :: cs, acc =>
    if pat.isPrefixOf (c :: cs) then
      some (acc.reverse, (c :: cs).drop pat.length)
    else
      findSublistGo pat cs (c :: acc)

def findSublist (pat cs : List Char) : Option (List Char × List Char) :=
  findSublistGo pat cs []

def openComment : List Char := "<!--".toList
def closeComment : List Char := "-->".toList
def boltV1Prefix : List Char := "bolt:v1".toList
def boltV2Prefix : List Char := "bolt:v2".toList

/-- Which `bolt:v*` tag (both 7 characters) an HTML comment body starts with. -/
def tagOf (inner : List Char) : Option Version :=
  if boltV1Prefix.isPrefixOf inner then some .v1
  else if boltV2Prefix.isPrefixOf inner then some .v2
  else none

/-- Scan all `<!-- ... -->` comments, failing closed on any unterminated `<!--`
    and returning each tag with the body after `"bolt:v1"` / `"bolt:v2"` (matching
    `scan_bolt_comments`). -/
def scanBoltCommentsFuel : Nat → List Char → Except String (List (Version × String))
  | 0, _ => .ok []
  | fuel + 1, cs =>
    match findSublist openComment cs with
    | none => .ok []
    | some (_, afterOpen) =>
      match findSublist closeComment afterOpen with
      | none => .error "unterminated HTML comment"
      | some (innerRaw, afterClose) =>
        let inner := trimChars innerRaw
        match scanBoltCommentsFuel fuel afterClose with
        | .error e => .error e
        | .ok rest =>
          match tagOf inner with
          | none => .ok rest
          | some ver =>
            let bodyChars := inner.drop 7
            match bodyChars with
            | [] => .ok ((ver, "") :: rest)
            | c :: _ =>
              if isAsciiWs c then .ok ((ver, String.ofList bodyChars) :: rest)
              else .ok rest

def scanBoltComments (markdown : String) : Except String (List (Version × String)) :=
  scanBoltCommentsFuel (markdown.toList.length + 1) markdown.toList

structure Fields where
  commitB3 : Option String := none
  treeB3 : Option String := none
  parentB3s : Option (List String) := none
deriving DecidableEq, Repr

def parseParentsVal (ver : Version) (v : String) : Except String (List String) :=
  if v == "none" then .ok []
  else
    let parts := splitCommas v
    if parts.all (isValidDigestIn ver) then .ok parts
    else .error "invalid parent digest"

def parseBodyTokens (ver : Version) : List String → Fields → Except String Fields
  | [], f => .ok f
  | tok :: rest, f =>
    match splitOnceEq tok with
    | none => .error "malformed bolt token"
    | some (k, v) =>
      if k == "commit" then
        if !isValidDigestIn ver v then .error "invalid commit digest"
        else match f.commitB3 with
        | some _ => .error "duplicate commit= field"
        | none => parseBodyTokens ver rest { f with commitB3 := some v }
      else if k == "tree" then
        if !isValidDigestIn ver v then .error "invalid tree digest"
        else match f.treeB3 with
        | some _ => .error "duplicate tree= field"
        | none => parseBodyTokens ver rest { f with treeB3 := some v }
      else if k == "parents" then
        match parseParentsVal ver v with
        | .error e => .error e
        | .ok ps =>
          match f.parentB3s with
          | some _ => .error "duplicate parents= field"
          | none => parseBodyTokens ver rest { f with parentB3s := some ps }
      else
        .error "unknown bolt field"

def finishFields (f : Fields) : Except String Provenance :=
  match f.commitB3, f.treeB3, f.parentB3s with
  | some c, some t, some ps => .ok ⟨c, t, ps⟩
  | none, _, _ => .error "missing commit= field"
  | _, none, _ => .error "missing tree= field"
  | _, _, none => .error "missing parents= field"

def parseBody (ver : Version) (body : String) : Except String Provenance :=
  match parseBodyTokens ver (splitWs body) {} with
  | .error e => .error e
  | .ok f => finishFields f

def mergeParsedComments : List (Version × String) → Option Provenance → Except String Provenance
  | [], some p => .ok p
  | [], none => .error "no bolt comment found"
  | b :: rest, acc =>
    match parseBody b.1 b.2 with
    | .error e => .error e
    | .ok p =>
      match acc with
      | none => mergeParsedComments rest (some p)
      | some prev =>
        if prev != p then .error "conflicting bolt comments"
        else mergeParsedComments rest (some prev)

/-- Full parser matching `src/boundaries.rs::parse_forge_comment`. -/
def parseForgeComment (markdown : String) : Except String Provenance :=
  match scanBoltComments markdown with
  | .error e => .error e
  | .ok bodies => mergeParsedComments bodies none

/-- Formatter matching `src/boundaries.rs::format_forge_comment`. -/
def formatForgeComment (ver : Version) (p : Provenance) : String :=
  let parents := if p.parentB3s.isEmpty then "none" else String.intercalate "," p.parentB3s
  let tag := match ver with
    | .v1 => "bolt:v1"
    | .v2 => "bolt:v2"
  "<!-- " ++ tag ++ " commit=" ++ p.commitB3 ++ " tree=" ++ p.treeB3 ++ " parents=" ++ parents ++ " -->"

theorem parseForgeComment_rejects_empty :
    parseForgeComment "" = .error "no bolt comment found" := rfl

/-- **Unterminated HTML Comment Fail-Closed:** if `openComment` occurs in `cs`
    with no matching `closeComment` in the remainder, `scanBoltCommentsFuel`
    always returns `.error "unterminated HTML comment"`. -/
theorem scanBoltComments_rejects_unterminated (fuel : Nat) (cs before after : List Char)
    (hopen : findSublist openComment cs = some (before, after))
    (hnoclose : findSublist closeComment after = none) :
    scanBoltCommentsFuel (fuel + 1) cs = .error "unterminated HTML comment" := by
  unfold scanBoltCommentsFuel
  rw [hopen]
  dsimp only
  rw [hnoclose]

/-- **Unknown Field Rejection:** any token `k=v` with `k ∉ {"commit","tree","parents"}`
    fails closed in `parseBodyTokens`. -/
theorem parseBodyTokens_rejects_unknown_field (ver : Version) (tok : String) (rest : List String)
    (f : Fields) (k v : String)
    (heq : splitOnceEq tok = some (k, v))
    (hk1 : k ≠ "commit") (hk2 : k ≠ "tree") (hk3 : k ≠ "parents") :
    parseBodyTokens ver (tok :: rest) f = .error "unknown bolt field" := by
  have b1 : (k == "commit") = false := beq_false_of_ne hk1
  have b2 : (k == "tree") = false := beq_false_of_ne hk2
  have b3 : (k == "parents") = false := beq_false_of_ne hk3
  simp [parseBodyTokens, heq, b1, b2, b3]

private theorem parseBodyTokens_preserves_commit (ver : Version) (toks : List String) (f f' : Fields) (c : String)
    (hc : f.commitB3 = some c) (hok : parseBodyTokens ver toks f = .ok f') :
    f'.commitB3 = some c := by
  induction toks generalizing f with
  | nil => simp [parseBodyTokens] at hok; rw [← hok]; exact hc
  | cons tok rest ih =>
    unfold parseBodyTokens at hok
    cases hsp : splitOnceEq tok with
    | none => rw [hsp] at hok; cases hok
    | some kv =>
      rcases kv with ⟨k, v⟩; rw [hsp] at hok; dsimp only at hok
      cases hk1 : (k == "commit") with
      | true =>
        simp only [hk1, ↓reduceIte] at hok
        cases hv : isValidDigestIn ver v with
        | false => simp [hv] at hok
        | true => simp [hv, hc] at hok
      | false =>
        simp only [hk1, Bool.false_eq_true, ↓reduceIte] at hok
        cases hk2 : (k == "tree") with
        | true =>
          simp only [hk2, ↓reduceIte] at hok
          cases hv : isValidDigestIn ver v with
          | false => simp [hv] at hok
          | true =>
            simp only [hv, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok
            cases ht : f.treeB3 with
            | some _ => rw [ht] at hok; cases hok
            | none => rw [ht] at hok; exact ih { f with treeB3 := some v } hc hok
        | false =>
          simp only [hk2, Bool.false_eq_true, ↓reduceIte] at hok
          cases hk3 : (k == "parents") with
          | false => simp [hk3] at hok
          | true =>
            simp only [hk3, ↓reduceIte] at hok
            cases hpv : parseParentsVal ver v with
            | error _ => rw [hpv] at hok; cases hok
            | ok ps =>
              rw [hpv] at hok
              cases hp : f.parentB3s with
              | some _ => rw [hp] at hok; cases hok
              | none => rw [hp] at hok; exact ih { f with parentB3s := some ps } hc hok

private theorem parseBodyTokens_append_err (ver : Version) (a b : List String) (f : Fields)
    (hfail : ∀ f', ∃ e, parseBodyTokens ver b f' = .error e) :
    ∃ e, parseBodyTokens ver (a ++ b) f = .error e := by
  induction a generalizing f with
  | nil => exact hfail f
  | cons tok rest ih =>
    rw [List.cons_append]
    unfold parseBodyTokens
    cases splitOnceEq tok with
    | none => exact ⟨"malformed bolt token", rfl⟩
    | some kv =>
      rcases kv with ⟨k, v⟩; dsimp only
      cases (k == "commit") with
      | true =>
        simp only [↓reduceIte]
        cases isValidDigestIn ver v with
        | false => exact ⟨"invalid commit digest", by simp⟩
        | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          cases f.commitB3 with
          | some _ => exact ⟨"duplicate commit= field", rfl⟩
          | none => exact ih { f with commitB3 := some v }
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        cases (k == "tree") with
        | true =>
          simp only [↓reduceIte]
          cases isValidDigestIn ver v with
          | false => exact ⟨"invalid tree digest", by simp⟩
          | true =>
            simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            cases f.treeB3 with
            | some _ => exact ⟨"duplicate tree= field", rfl⟩
            | none => exact ih { f with treeB3 := some v }
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases (k == "parents") with
          | false => exact ⟨"unknown bolt field", by simp⟩
          | true =>
            simp only [↓reduceIte]
            cases parseParentsVal ver v with
            | error e => exact ⟨e, rfl⟩
            | ok ps =>
              cases f.parentB3s with
              | some _ => exact ⟨"duplicate parents= field", rfl⟩
              | none => exact ih { f with parentB3s := some ps }

/-- **Duplicate `commit=` Field Rejection:** two `commit=...` tokens anywhere in
    a `bolt:v1` or `bolt:v2` comment fail closed. -/
theorem parseBodyTokens_rejects_dup_commit (ver : Version)
    (pre mid post : List String) (t1 t2 v1 v2 : String) (f : Fields)
    (h1 : splitOnceEq t1 = some ("commit", v1))
    (h2 : splitOnceEq t2 = some ("commit", v2)) :
    ∃ e, parseBodyTokens ver (pre ++ t1 :: mid ++ t2 :: post) f = .error e := by
  have hassoc : pre ++ t1 :: mid ++ t2 :: post = pre ++ (t1 :: (mid ++ (t2 :: post))) := by
    simp [List.append_assoc]
  rw [hassoc]
  apply parseBodyTokens_append_err ver pre _ f
  intro f0
  unfold parseBodyTokens
  rw [h1]; dsimp only
  simp only [beq_self_eq_true, ↓reduceIte]
  cases hv1 : isValidDigestIn ver v1 with
  | false => exact ⟨"invalid commit digest", by simp⟩
  | true =>
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    cases f0.commitB3 with
    | some _ => exact ⟨"duplicate commit= field", rfl⟩
    | none =>
      have hmid : ∀ (ms : List String) (fm : Fields), fm.commitB3 = some v1 →
          ∃ e, parseBodyTokens ver (ms ++ t2 :: post) fm = .error e := by
        intro ms
        induction ms with
        | nil =>
          intro fm hfm
          rw [List.nil_append]; unfold parseBodyTokens
          rw [h2]; dsimp only; simp only [beq_self_eq_true, ↓reduceIte]
          cases isValidDigestIn ver v2 with
          | false => exact ⟨"invalid commit digest", by simp⟩
          | true => simp [hfm]
        | cons mhd mtl ih =>
          intro fm hfm
          rw [List.cons_append]
          -- If parsing mhd fails, we're done; if it succeeds, commitB3 stays `some v1`!
          have hstep : ∀ fm1, parseBodyTokens ver [mhd] fm = .ok fm1 → fm1.commitB3 = some v1 :=
            fun fm1 hok => parseBodyTokens_preserves_commit ver [mhd] fm fm1 v1 hfm hok
          unfold parseBodyTokens at hstep ⊢
          cases hsp : splitOnceEq mhd with
          | none => exact ⟨"malformed bolt token", rfl⟩
          | some kv =>
            rcases kv with ⟨mk, mv⟩; dsimp only
            cases hk1 : (mk == "commit") with
            | true =>
              simp only [↓reduceIte]
              cases isValidDigestIn ver mv with
              | false => exact ⟨"invalid commit digest", by simp⟩
              | true => simp [hfm]
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases hk2 : (mk == "tree") with
              | true =>
                simp only [↓reduceIte]
                cases isValidDigestIn ver mv with
                | false => exact ⟨"invalid tree digest", by simp⟩
                | true =>
                  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                  cases fm.treeB3 with
                  | some _ => exact ⟨"duplicate tree= field", rfl⟩
                  | none => exact ih { fm with treeB3 := some mv } hfm
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                cases hk3 : (mk == "parents") with
                | false => exact ⟨"unknown bolt field", by simp⟩
                | true =>
                  simp only [↓reduceIte]
                  cases parseParentsVal ver mv with
                  | error e => exact ⟨e, rfl⟩
                  | ok ps =>
                    cases fm.parentB3s with
                    | some _ => exact ⟨"duplicate parents= field", rfl⟩
                    | none => exact ih { fm with parentB3s := some ps } hfm
      exact hmid mid { f0 with commitB3 := some v1 } rfl

private theorem mergeParsedComments_append_err (a b : List (Version × String)) (acc : Option Provenance)
    (hfail : ∀ acc', ∃ e, mergeParsedComments b acc' = .error e) :
    ∃ e, mergeParsedComments (a ++ b) acc = .error e := by
  induction a generalizing acc with
  | nil => exact hfail acc
  | cons hd tl ih =>
    rw [List.cons_append]
    unfold mergeParsedComments
    cases parseBody hd.1 hd.2 with
    | error e => exact ⟨e, rfl⟩
    | ok p =>
      cases acc with
      | none => exact ih (some p)
      | some prev =>
        cases hcmp : (prev != p) with
        | true => exact ⟨"conflicting bolt comments", by simp [hcmp]⟩
        | false => simp only [hcmp, Bool.false_eq_true, ↓reduceIte]; exact ih (some prev)

private theorem mergeParsedComments_second_conflict
    (ms post : List (Version × String)) (b2 : Version × String) (p1 p2 : Provenance)
    (h2 : parseBody b2.1 b2.2 = .ok p2) (hne : p1 ≠ p2) :
    ∃ e, mergeParsedComments (ms ++ b2 :: post) (some p1) = .error e := by
  induction ms with
  | nil =>
    rw [List.nil_append]
    unfold mergeParsedComments
    rw [h2]
    have hb : (p1 != p2) = true := bne_iff_ne.mpr hne
    exact ⟨"conflicting bolt comments", by simp [hb]⟩
  | cons hd tl ih =>
    rw [List.cons_append]
    unfold mergeParsedComments
    cases parseBody hd.1 hd.2 with
    | error e => exact ⟨e, rfl⟩
    | ok p =>
      cases hcmp : (p1 != p) with
      | true => exact ⟨"conflicting bolt comments", by simp [hcmp]⟩
      | false => simp only [hcmp, Bool.false_eq_true, ↓reduceIte]; exact ih

/-- **Conflicting Multi-Comment Rejection (`controls.py` security invariant):**
    If a document contains two `bolt:v1` / `bolt:v2` comments parsing to distinct
    `Provenance` values `p1 ≠ p2`, `mergeParsedComments` ALWAYS fails closed. -/
theorem mergeParsedComments_rejects_conflict
    (pre mid post : List (Version × String)) (b1 b2 : Version × String) (p1 p2 : Provenance)
    (h1 : parseBody b1.1 b1.2 = .ok p1) (h2 : parseBody b2.1 b2.2 = .ok p2) (hne : p1 ≠ p2) :
    ∃ e, mergeParsedComments (pre ++ b1 :: mid ++ b2 :: post) none = .error e := by
  have hassoc : pre ++ b1 :: mid ++ b2 :: post = pre ++ (b1 :: (mid ++ (b2 :: post))) := by
    simp [List.append_assoc]
  rw [hassoc]
  apply mergeParsedComments_append_err pre _ none
  intro acc
  unfold mergeParsedComments
  rw [h1]
  cases acc with
  | none => exact mergeParsedComments_second_conflict mid post b2 p1 p2 h2 hne
  | some prev =>
    cases hcmp : (prev != p1) with
    | true => exact ⟨"conflicting bolt comments", by simp [hcmp]⟩
    | false =>
      simp only [hcmp, Bool.false_eq_true, ↓reduceIte]
      have hp : prev = p1 := by
        cases h0 : (prev == p1) with
        | true => exact eq_of_beq h0
        | false => simp [bne, h0] at hcmp
      subst hp
      exact mergeParsedComments_second_conflict mid post b2 prev p2 h2 hne

/-- **Tail of a `b31` Digest:** a `b3:` digest whose last character is neither `1`
    nor `h`, such as one of git-bolt 5, is rejected. -/
theorem isValidB3Chars_rejects_other_tail (rest : List Char)
    (h1 : rest.getLast? ≠ some '1') (hh : rest.getLast? ≠ some 'h') :
    isValidB3Chars ('b' :: '3' :: ':' :: rest) = false := by
  simp [isValidB3Chars, h1, hh]

/-- **Hex Is Never a `b3:` Digest:** a string of lowercase hex characters, such
    as a 64-hex v1 digest, is never a valid v2 digest (`:` is not a hex character). -/
theorem isValidB3Chars_rejects_hex (cs : List Char) (h : cs.all isLowerHexChar = true) :
    isValidB3Chars cs = false := by
  unfold isValidB3Chars
  split
  · simp [isLowerHexChar] at h
  · rfl

end JjBolt.ForgeComment
