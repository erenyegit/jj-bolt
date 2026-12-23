/-!
# RFC 5322 `X-Bolt-*` Email Patch Header Model (`src/boundaries.rs`)

Machine-checked Lean 4 proofs of `jj-bolt`'s UTF-8 RFC 5322 email patch
provenance header parser (`src/boundaries.rs::parse_patch_headers`, over valid
UTF-8 messages; non-UTF-8 raw byte headers/bodies in `parse_patch_headers_bytes`
are outside this `String`-based model), differential-tested against shipped Rust
via L3 conformance vectors (`TestVectors.lean` / `tests/lean_conformance.rs`):

1. **Header/Body Spoof Immunity (`unfoldHeadersGo_ignores_body`,
   `parsePatchHeaders_body_spoof_immune`):** parsing stops strictly at the
   first blank line (`""` / `"\r"`), so arbitrary UTF-8 email/patch body text
   (including forged `X-Bolt-Commit:`/`X-Bolt-Tree:`/`X-Bolt-Version:` lines)
   can never spoof or conflict with the header section.
2. **Leading Continuation Rejection (`unfoldHeaders_rejects_leading_continuation`):**
   an RFC 5322 folded continuation line (`SP` or `HTAB`) before any header
   always fails closed.
3. **Version & Uniqueness Enforcement (`finishFields_rejects_missing_version`,
   `parseLogicalHeaders_rejects_bad_version`, `applyVersion_rejects_conflict`,
   `parseLogicalHeaders_rejects_dup_commit`):** missing, unsupported (not `1`
   or `2`) or conflicting `X-Bolt-Version` headers and duplicate
   `X-Bolt-Commit` headers fail closed.
4. **One Digest Form per Message (`finishFields_rejects_mixed_commit`):**
   an `X-Bolt-Commit` value in `b3:<52-crockford>` form under
   `X-Bolt-Version: 1`, or in legacy `blake3 <64-hex>` form under
   `X-Bolt-Version: 2`, fails closed. (`finishFields` applies the same rule
   to the tree and parent values; the theorem covers the commit value.) -/

namespace JjBolt.PatchHeaders

structure Provenance where
  commitB3 : String
  treeB3 : String
  parentB3s : List String
deriving DecidableEq, Repr

def asciiToLower (c : Char) : Char :=
  if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

def lowerString (s : String) : String :=
  String.ofList (s.toList.map asciiToLower)

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isValidDigest (s : String) : Bool :=
  s.toList.length == 64 && s.toList.all isLowerHexChar

def crockfordAlphabet : List Char := "0123456789abcdefghjkmnpqrstvwxyz".toList

def isCrockfordChar (c : Char) : Bool := crockfordAlphabet.contains c

/-- `b3:` + 52 lowercase Crockford Base32 characters ending in `1` or `h`
    (same rule as `JjBolt.ForgeComment.isValidB3Chars`). -/
def isValidB3Chars : List Char → Bool
  | 'b' :: '3' :: ':' :: rest =>
    rest.length == 52 && rest.all isCrockfordChar && (rest.getLast? == some '1' || rest.getLast? == some 'h')
  | _ => false

def isValidB3 (s : String) : Bool := isValidB3Chars s.toList

def stripOneCR (s : String) : String :=
  match s.toList.reverse with
  | '\r' :: rest => String.ofList rest.reverse
  | _ => s

def isHdrWs (c : Char) : Bool :=
  c == ' ' || c == '\t'

def trimHdrWsLeft : List Char → List Char
  | [] => []
  | c :: cs => if isHdrWs c then trimHdrWsLeft cs else c :: cs

def trimHdrWs (s : String) : String :=
  String.ofList (trimHdrWsLeft (trimHdrWsLeft s.toList).reverse).reverse

def startsWithHdrWs (s : String) : Bool :=
  match s.toList with
  | c :: _ => isHdrWs c
  | [] => false

/-- RFC 5322 header unfolding up to the first blank line, matching
    `parse_patch_headers_bytes` (`src/boundaries.rs`). -/
def unfoldHeadersGo : List String → List String → Except String (List String)
  | [], accRev => .ok accRev.reverse
  | rawLine :: rest, accRev =>
    let line := stripOneCR rawLine
    if line.isEmpty then
      .ok accRev.reverse
    else if startsWithHdrWs line then
      match accRev with
      | [] => .error "RFC 5322 continuation line before any header"
      | prev :: older =>
        unfoldHeadersGo rest ((prev ++ " " ++ trimHdrWs line) :: older)
    else
      unfoldHeadersGo rest (line :: accRev)

def unfoldHeaders (lines : List String) : Except String (List String) :=
  unfoldHeadersGo lines []

/-- Split `s` at the first `':'` (matching `line.iter().position(|&b| b == b':')`). -/
def splitColonGo : List Char → List Char → Option (String × String)
  | [], _ => none
  | c :: cs, acc =>
    if c == ':' then some (String.ofList acc.reverse, String.ofList cs)
    else splitColonGo cs (c :: acc)

def splitColon (s : String) : Option (String × String) :=
  splitColonGo s.toList []

def hasPrefix (pfx s : String) : Bool :=
  pfx.toList.isPrefixOf s.toList

def stripPrefix (pfx s : String) : Option String :=
  if hasPrefix pfx s then
    some (String.ofList (s.toList.drop pfx.toList.length))
  else
    none

structure Fields where
  version : Option String := none
  commitB3 : Option String := none
  treeB3 : Option String := none
  parentB3sRev : List String := []
deriving DecidableEq, Repr

/-- `X-Bolt-Version` handling: only `1` or `2`, and repeated headers must agree. -/
def applyVersion (f : Fields) (v : String) : Except String Fields :=
  if v != "1" && v != "2" then .error "unsupported X-Bolt-Version"
  else match f.version with
    | some prev => if prev != v then .error "conflicting X-Bolt-Version headers" else .ok f
    | none => .ok { f with version := some v }

/-- One `X-Bolt-Commit` / `X-Bolt-Tree` / `X-Bolt-Parent` value: legacy
    `blake3 <64-hex>` (kept as the hex) or `b3:<52-crockford>` (kept whole),
    matching `parse_patch_digest`. -/
def parseDigestVal (v : String) : Except String String :=
  match stripPrefix "blake3 " v with
  | some hex => if isValidDigest hex then .ok hex else .error "invalid X-Bolt hex digest"
  | none =>
    if hasPrefix "b3:" v then
      if isValidB3 v then .ok v else .error "invalid X-Bolt b3 digest"
    else .error "X-Bolt digest must be blake3 <64-hex> or b3:<52-crockford>"

def parseLogicalHeaders : List String → Fields → Except String Fields
  | [], f => .ok f
  | line :: rest, f =>
    match splitColon line with
    | none => parseLogicalHeaders rest f
    | some (rawName, rawVal) =>
      let nameLow := lowerString rawName
      if !hasPrefix "x-bolt-" nameLow then
        parseLogicalHeaders rest f
      else
        let v := trimHdrWs rawVal
        if nameLow == "x-bolt-version" then
          match applyVersion f v with
          | .error e => .error e
          | .ok f' => parseLogicalHeaders rest f'
        else if nameLow == "x-bolt-commit" then
          match parseDigestVal v with
          | .error e => .error e
          | .ok d =>
            match f.commitB3 with
            | some _ => .error "duplicate X-Bolt-Commit header"
            | none => parseLogicalHeaders rest { f with commitB3 := some d }
        else if nameLow == "x-bolt-tree" then
          match parseDigestVal v with
          | .error e => .error e
          | .ok d =>
            match f.treeB3 with
            | some _ => .error "duplicate X-Bolt-Tree header"
            | none => parseLogicalHeaders rest { f with treeB3 := some d }
        else if nameLow == "x-bolt-parent" then
          match parseDigestVal v with
          | .error e => .error e
          | .ok d => parseLogicalHeaders rest { f with parentB3sRev := d :: f.parentB3sRev }
        else
          parseLogicalHeaders rest f

/-- `b3:` form (version 2); a v1 hex digest never starts with `b3:`. -/
def isB3Form (d : String) : Bool := hasPrefix "b3:" d

def finishFields (f : Fields) : Except String Provenance :=
  match f.version with
  | none => .error "missing X-Bolt-Version header"
  | some ver =>
    match f.commitB3, f.treeB3 with
    | some c, some t =>
      let want := ver == "2"
      if isB3Form c == want && isB3Form t == want && f.parentB3sRev.all (fun d => isB3Form d == want) then
        .ok ⟨c, t, f.parentB3sRev.reverse⟩
      else .error "X-Bolt-* digests must all use the X-Bolt-Version form"
    | none, _ => .error "missing X-Bolt-Commit header"
    | _, none => .error "missing X-Bolt-Tree header"

def splitLinesGo : List Char → List Char → List String
  | [], cur => [String.ofList cur.reverse]
  | '\n' :: cs, cur => String.ofList cur.reverse :: splitLinesGo cs []
  | c :: cs, cur => splitLinesGo cs (c :: cur)

def splitLines (s : String) : List String :=
  splitLinesGo s.toList []

/-- Full UTF-8 parser matching `src/boundaries.rs::parse_patch_headers`. -/
def parsePatchHeadersLines (lines : List String) : Except String Provenance :=
  match unfoldHeaders lines with
  | .error e => .error e
  | .ok logical =>
    match parseLogicalHeaders logical {} with
    | .error e => .error e
    | .ok f => finishFields f

def parsePatchHeaders (mbox : String) : Except String Provenance :=
  parsePatchHeadersLines (splitLines mbox)

/-- **Header/Body Boundary Isolation:** if `hdrLines` contains no blank line
    and `blank` strips to `""`, then any arbitrary `body1` / `body2` after
    `blank` yields identical unfolded headers. -/
theorem unfoldHeadersGo_ignores_body
    (hdrLines body1 body2 acc : List String) (blank : String)
    (hnoBlank : ∀ l ∈ hdrLines, (stripOneCR l).isEmpty = false)
    (hblank : (stripOneCR blank).isEmpty = true) :
    unfoldHeadersGo (hdrLines ++ blank :: body1) acc =
      unfoldHeadersGo (hdrLines ++ blank :: body2) acc := by
  induction hdrLines generalizing acc with
  | nil =>
    simp [unfoldHeadersGo, hblank]
  | cons hd tl ih =>
    have hhd : (stripOneCR hd).isEmpty = false := hnoBlank hd List.mem_cons_self
    have htl : ∀ l ∈ tl, (stripOneCR l).isEmpty = false :=
      fun l hl => hnoBlank l (List.mem_cons_of_mem _ hl)
    rw [List.cons_append, List.cons_append]
    unfold unfoldHeadersGo
    simp only [hhd, Bool.false_eq_true, ↓reduceIte]
    cases startsWithHdrWs (stripOneCR hd) with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ih (stripOneCR hd :: acc) htl
    | true =>
      simp only [↓reduceIte]
      cases acc with
      | nil => rfl
      | cons prev older => exact ih ((prev ++ " " ++ trimHdrWs (stripOneCR hd)) :: older) htl

/-- **Email Body Spoof Immunity Theorem:** appending any forged `X-Bolt-*`
    lines in the email/patch body after the blank header separator never
    changes `parsePatchHeadersLines`. -/
theorem parsePatchHeaders_body_spoof_immune
    (hdrLines body1 body2 : List String) (blank : String)
    (hnoBlank : ∀ l ∈ hdrLines, (stripOneCR l).isEmpty = false)
    (hblank : (stripOneCR blank).isEmpty = true) :
    parsePatchHeadersLines (hdrLines ++ blank :: body1) =
      parsePatchHeadersLines (hdrLines ++ blank :: body2) := by
  unfold parsePatchHeadersLines unfoldHeaders
  rw [unfoldHeadersGo_ignores_body hdrLines body1 body2 [] blank hnoBlank hblank]

/-- **Leading Continuation Rejection:** a folded line (`SP` or `HTAB`) before
    any header line always fails closed. -/
theorem unfoldHeaders_rejects_leading_continuation (first : String) (rest : List String)
    (hne : (stripOneCR first).isEmpty = false)
    (hws : startsWithHdrWs (stripOneCR first) = true) :
    unfoldHeaders (first :: rest) = .error "RFC 5322 continuation line before any header" := by
  simp [unfoldHeaders, unfoldHeadersGo, hne, hws]

private theorem applyVersion_commit {f f' : Fields} {v : String} (h : applyVersion f v = .ok f') :
    f'.commitB3 = f.commitB3 := by
  unfold applyVersion at h
  split at h <;> (try split at h) <;> (try split at h) <;> (cases h) <;> rfl

private theorem parseLogicalHeaders_append_err (a b : List String) (f : Fields)
    (hfail : ∀ f', ∃ e, parseLogicalHeaders b f' = .error e) :
    ∃ e, parseLogicalHeaders (a ++ b) f = .error e := by
  induction a generalizing f with
  | nil => exact hfail f
  | cons hd tl ih =>
    rw [List.cons_append]
    unfold parseLogicalHeaders
    cases splitColon hd with
    | none => exact ih f
    | some nv =>
      rcases nv with ⟨rawName, rawVal⟩; dsimp only
      cases hasPrefix "x-bolt-" (lowerString rawName) with
      | false => simp only [Bool.not_false, ↓reduceIte]; exact ih f
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        cases (lowerString rawName == "x-bolt-version") with
        | true =>
          simp only [↓reduceIte]
          cases applyVersion f (trimHdrWs rawVal) with
          | error e => exact ⟨e, rfl⟩
          | ok f' => exact ih f'
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases (lowerString rawName == "x-bolt-commit") with
          | true =>
            simp only [↓reduceIte]
            cases parseDigestVal (trimHdrWs rawVal) with
            | error e => exact ⟨e, rfl⟩
            | ok d =>
              cases f.commitB3 with
              | some _ => exact ⟨"duplicate X-Bolt-Commit header", rfl⟩
              | none => exact ih { f with commitB3 := some d }
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            cases (lowerString rawName == "x-bolt-tree") with
            | true =>
              simp only [↓reduceIte]
              cases parseDigestVal (trimHdrWs rawVal) with
              | error e => exact ⟨e, rfl⟩
              | ok d =>
                cases f.treeB3 with
                | some _ => exact ⟨"duplicate X-Bolt-Tree header", rfl⟩
                | none => exact ih { f with treeB3 := some d }
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases (lowerString rawName == "x-bolt-parent") with
              | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih f
              | true =>
                simp only [↓reduceIte]
                cases parseDigestVal (trimHdrWs rawVal) with
                | error e => exact ⟨e, rfl⟩
                | ok d => exact ih { f with parentB3sRev := d :: f.parentB3sRev }

/-- **Unsupported `X-Bolt-Version` Rejection:** any `X-Bolt-Version` header
    whose trimmed value is neither `"1"` nor `"2"` fails closed. -/
theorem parseLogicalHeaders_rejects_bad_version
    (pre post : List String) (hdr rawName rawVal : String) (f : Fields)
    (hsp : splitColon hdr = some (rawName, rawVal))
    (hname : lowerString rawName = "x-bolt-version")
    (hbad1 : trimHdrWs rawVal ≠ "1") (hbad2 : trimHdrWs rawVal ≠ "2") :
    ∃ e, parseLogicalHeaders (pre ++ hdr :: post) f = .error e := by
  apply parseLogicalHeaders_append_err pre (hdr :: post) f
  intro f0
  unfold parseLogicalHeaders
  rw [hsp]; dsimp only
  rw [hname]
  have hpfx : hasPrefix "x-bolt-" "x-bolt-version" = true := rfl
  exact ⟨"unsupported X-Bolt-Version", by simp [hpfx, applyVersion, hbad1, hbad2]⟩

/-- **Conflicting `X-Bolt-Version` Rejection:** once a version is recorded, an
    `X-Bolt-Version` header with a different value fails closed. -/
theorem applyVersion_rejects_conflict (f : Fields) (prev v : String)
    (hprev : f.version = some prev) (hne : prev ≠ v) :
    ∃ e, applyVersion f v = .error e := by
  unfold applyVersion
  split
  · exact ⟨_, rfl⟩
  · rw [hprev]; exact ⟨"conflicting X-Bolt-Version headers", by simp [hne]⟩

/-- **Missing `X-Bolt-Version` Rejection:** finishing without seeing a
    supported `X-Bolt-Version` header always fails closed. -/
theorem finishFields_rejects_missing_version (f : Fields) (h : f.version = none) :
    finishFields f = .error "missing X-Bolt-Version header" := by
  simp [finishFields, h]

/-- **Mixed Digest Forms Rejection:** an `X-Bolt-Commit` value whose form
    (`b3:` or legacy hex) does not match the `X-Bolt-Version` (`2` or `1`)
    fails closed. -/
theorem finishFields_rejects_mixed_commit (f : Fields) (ver c t : String)
    (hv : f.version = some ver) (hc : f.commitB3 = some c) (ht : f.treeB3 = some t)
    (hform : (isB3Form c == (ver == "2")) = false) :
    ∃ e, finishFields f = .error e := by
  unfold finishFields
  rw [hv]; dsimp only
  rw [hc, ht]; dsimp only
  rw [hform]
  exact ⟨"X-Bolt-* digests must all use the X-Bolt-Version form", by simp⟩

/-- **Duplicate `X-Bolt-Commit` Rejection:** two `X-Bolt-Commit` headers in
    the header block always fail closed. -/
theorem parseLogicalHeaders_rejects_dup_commit
    (pre mid post : List String) (h1 h2 n1 v1 n2 v2 : String) (f : Fields)
    (hsp1 : splitColon h1 = some (n1, v1)) (hn1 : lowerString n1 = "x-bolt-commit")
    (hsp2 : splitColon h2 = some (n2, v2)) (hn2 : lowerString n2 = "x-bolt-commit") :
    ∃ e, parseLogicalHeaders (pre ++ h1 :: mid ++ h2 :: post) f = .error e := by
  have hassoc : pre ++ h1 :: mid ++ h2 :: post = pre ++ (h1 :: (mid ++ (h2 :: post))) := by
    simp [List.append_assoc]
  rw [hassoc]
  apply parseLogicalHeaders_append_err pre _ f
  intro f0
  have hpfx : hasPrefix "x-bolt-" "x-bolt-commit" = true := rfl
  have hnotv : ("x-bolt-commit" == "x-bolt-version") = false := rfl
  unfold parseLogicalHeaders
  rw [hsp1]; dsimp only
  rw [hn1, hpfx]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnotv, beq_self_eq_true]
  cases parseDigestVal (trimHdrWs v1) with
  | error e => exact ⟨e, rfl⟩
  | ok d1 =>
    cases f0.commitB3 with
    | some _ => exact ⟨"duplicate X-Bolt-Commit header", rfl⟩
    | none =>
      have hmid : ∀ (ms : List String) (fm : Fields), fm.commitB3 = some d1 →
          ∃ e, parseLogicalHeaders (ms ++ h2 :: post) fm = .error e := by
        intro ms
        induction ms with
        | nil =>
          intro fm hfm
          rw [List.nil_append]; unfold parseLogicalHeaders
          rw [hsp2]; dsimp only
          rw [hn2, hpfx]
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnotv, beq_self_eq_true]
          cases parseDigestVal (trimHdrWs v2) with
          | error e => exact ⟨e, rfl⟩
          | ok d2 => exact ⟨"duplicate X-Bolt-Commit header", by simp [hfm]⟩
        | cons mhd mtl ih =>
          intro fm hfm
          rw [List.cons_append]; unfold parseLogicalHeaders
          cases splitColon mhd with
          | none => exact ih fm hfm
          | some nv =>
            rcases nv with ⟨mn, mv⟩; dsimp only
            cases hasPrefix "x-bolt-" (lowerString mn) with
            | false => simp only [Bool.not_false, ↓reduceIte]; exact ih fm hfm
            | true =>
              simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
              cases (lowerString mn == "x-bolt-version") with
              | true =>
                simp only [↓reduceIte]
                cases hav : applyVersion fm (trimHdrWs mv) with
                | error e => exact ⟨e, rfl⟩
                | ok fm' => exact ih fm' (by rw [applyVersion_commit hav]; exact hfm)
              | false =>
                simp only [Bool.false_eq_true, ↓reduceIte]
                cases (lowerString mn == "x-bolt-commit") with
                | true =>
                  simp only [↓reduceIte]
                  cases parseDigestVal (trimHdrWs mv) with
                  | error e => exact ⟨e, rfl⟩
                  | ok d => exact ⟨"duplicate X-Bolt-Commit header", by simp [hfm]⟩
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  cases (lowerString mn == "x-bolt-tree") with
                  | true =>
                    simp only [↓reduceIte]
                    cases parseDigestVal (trimHdrWs mv) with
                    | error e => exact ⟨e, rfl⟩
                    | ok d =>
                      cases fm.treeB3 with
                      | some _ => exact ⟨"duplicate X-Bolt-Tree header", rfl⟩
                      | none => exact ih { fm with treeB3 := some d } hfm
                  | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    cases (lowerString mn == "x-bolt-parent") with
                    | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih fm hfm
                    | true =>
                      simp only [↓reduceIte]
                      cases parseDigestVal (trimHdrWs mv) with
                      | error e => exact ⟨e, rfl⟩
                      | ok d => exact ih { fm with parentB3sRev := d :: fm.parentB3sRev } hfm
      exact hmid mid { f0 with commitB3 := some d1 } rfl

end JjBolt.PatchHeaders
