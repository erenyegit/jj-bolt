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
   `parseLogicalHeaders_rejects_bad_version`,
   `parseLogicalHeaders_rejects_dup_commit`):** missing or unsupported
   `X-Bolt-Version` and duplicate `X-Bolt-Commit` headers fail closed. -/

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
  versionSeen : Bool := false
  commitB3 : Option String := none
  treeB3 : Option String := none
  parentB3sRev : List String := []
deriving DecidableEq, Repr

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
          if v != "1" then .error "unsupported X-Bolt-Version"
          else parseLogicalHeaders rest { f with versionSeen := true }
        else if nameLow == "x-bolt-commit" then
          match stripPrefix "blake3 " v with
          | none => .error "X-Bolt-Commit must start with blake3"
          | some hex =>
            if !isValidDigest hex then .error "invalid X-Bolt-Commit hex"
            else match f.commitB3 with
            | some _ => .error "duplicate X-Bolt-Commit header"
            | none => parseLogicalHeaders rest { f with commitB3 := some hex }
        else if nameLow == "x-bolt-tree" then
          match stripPrefix "blake3 " v with
          | none => .error "X-Bolt-Tree must start with blake3"
          | some hex =>
            if !isValidDigest hex then .error "invalid X-Bolt-Tree hex"
            else match f.treeB3 with
            | some _ => .error "duplicate X-Bolt-Tree header"
            | none => parseLogicalHeaders rest { f with treeB3 := some hex }
        else if nameLow == "x-bolt-parent" then
          match stripPrefix "blake3 " v with
          | none => .error "X-Bolt-Parent must start with blake3"
          | some hex =>
            if !isValidDigest hex then .error "invalid X-Bolt-Parent hex"
            else parseLogicalHeaders rest { f with parentB3sRev := hex :: f.parentB3sRev }
        else
          parseLogicalHeaders rest f

def finishFields (f : Fields) : Except String Provenance :=
  if !f.versionSeen then .error "missing X-Bolt-Version: 1 header"
  else match f.commitB3, f.treeB3 with
  | some c, some t => .ok ⟨c, t, f.parentB3sRev.reverse⟩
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
          cases (trimHdrWs rawVal != "1") with
          | true => exact ⟨"unsupported X-Bolt-Version", by simp⟩
          | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih { f with versionSeen := true }
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases (lowerString rawName == "x-bolt-commit") with
          | true =>
            simp only [↓reduceIte]
            cases stripPrefix "blake3 " (trimHdrWs rawVal) with
            | none => exact ⟨"X-Bolt-Commit must start with blake3", rfl⟩
            | some hex =>
              cases hd1 : isValidDigest hex with
              | false => exact ⟨"invalid X-Bolt-Commit hex", by simp [hd1]⟩
              | true =>
                simp only [hd1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases f.commitB3 with
                | some _ => exact ⟨"duplicate X-Bolt-Commit header", rfl⟩
                | none => exact ih { f with commitB3 := some hex }
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            cases (lowerString rawName == "x-bolt-tree") with
            | true =>
              simp only [↓reduceIte]
              cases stripPrefix "blake3 " (trimHdrWs rawVal) with
              | none => exact ⟨"X-Bolt-Tree must start with blake3", rfl⟩
              | some hex =>
                cases hd2 : isValidDigest hex with
                | false => exact ⟨"invalid X-Bolt-Tree hex", by simp [hd2]⟩
                | true =>
                  simp only [hd2, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                  cases f.treeB3 with
                  | some _ => exact ⟨"duplicate X-Bolt-Tree header", rfl⟩
                  | none => exact ih { f with treeB3 := some hex }
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases (lowerString rawName == "x-bolt-parent") with
              | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih f
              | true =>
                simp only [↓reduceIte]
                cases stripPrefix "blake3 " (trimHdrWs rawVal) with
                | none => exact ⟨"X-Bolt-Parent must start with blake3", rfl⟩
                | some hex =>
                  cases hd3 : isValidDigest hex with
                  | false => exact ⟨"invalid X-Bolt-Parent hex", by simp [hd3]⟩
                  | true =>
                    simp only [hd3, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                    exact ih { f with parentB3sRev := hex :: f.parentB3sRev }

/-- **Unsupported `X-Bolt-Version` Rejection:** any `X-Bolt-Version` header
    whose trimmed value is not `"1"` fails closed. -/
theorem parseLogicalHeaders_rejects_bad_version
    (pre post : List String) (hdr rawName rawVal : String) (f : Fields)
    (hsp : splitColon hdr = some (rawName, rawVal))
    (hname : lowerString rawName = "x-bolt-version")
    (hbad : trimHdrWs rawVal ≠ "1") :
    ∃ e, parseLogicalHeaders (pre ++ hdr :: post) f = .error e := by
  apply parseLogicalHeaders_append_err pre (hdr :: post) f
  intro f0
  unfold parseLogicalHeaders
  rw [hsp]; dsimp only
  rw [hname]
  have hpfx : hasPrefix "x-bolt-" "x-bolt-version" = true := rfl
  have hne : (trimHdrWs rawVal != "1") = true := bne_iff_ne.mpr hbad
  exact ⟨"unsupported X-Bolt-Version", by simp [hpfx, hne]⟩

/-- **Missing `X-Bolt-Version: 1` Rejection:** finishing without seeing
    `X-Bolt-Version: 1` always fails closed. -/
theorem finishFields_rejects_missing_version (f : Fields) (h : f.versionSeen = false) :
    finishFields f = .error "missing X-Bolt-Version: 1 header" := by
  simp [finishFields, h]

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
  cases stripPrefix "blake3 " (trimHdrWs v1) with
  | none => exact ⟨"X-Bolt-Commit must start with blake3", rfl⟩
  | some hex1 =>
    cases hd1 : isValidDigest hex1 with
    | false => exact ⟨"invalid X-Bolt-Commit hex", by simp [hd1]⟩
    | true =>
      simp only [hd1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases f0.commitB3 with
      | some _ => exact ⟨"duplicate X-Bolt-Commit header", rfl⟩
      | none =>
        have hmid : ∀ (ms : List String) (fm : Fields), fm.commitB3 = some hex1 →
            ∃ e, parseLogicalHeaders (ms ++ h2 :: post) fm = .error e := by
          intro ms
          induction ms with
          | nil =>
            intro fm hfm
            rw [List.nil_append]; unfold parseLogicalHeaders
            rw [hsp2]; dsimp only
            rw [hn2, hpfx]
            simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnotv, beq_self_eq_true]
            cases stripPrefix "blake3 " (trimHdrWs v2) with
            | none => exact ⟨"X-Bolt-Commit must start with blake3", rfl⟩
            | some hex2 =>
              cases hd2 : isValidDigest hex2 with
              | false => exact ⟨"invalid X-Bolt-Commit hex", by simp [hd2]⟩
              | true => exact ⟨"duplicate X-Bolt-Commit header", by simp [hd2, hfm]⟩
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
                  cases (trimHdrWs mv != "1") with
                  | true => exact ⟨"unsupported X-Bolt-Version", by simp⟩
                  | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih { fm with versionSeen := true } hfm
                | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  cases (lowerString mn == "x-bolt-commit") with
                  | true =>
                    simp only [↓reduceIte]
                    cases stripPrefix "blake3 " (trimHdrWs mv) with
                    | none => exact ⟨"X-Bolt-Commit must start with blake3", rfl⟩
                    | some hex =>
                      cases hdm : isValidDigest hex with
                      | false => exact ⟨"invalid X-Bolt-Commit hex", by simp [hdm]⟩
                      | true => exact ⟨"duplicate X-Bolt-Commit header", by simp [hdm, hfm]⟩
                  | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    cases (lowerString mn == "x-bolt-tree") with
                    | true =>
                      simp only [↓reduceIte]
                      cases stripPrefix "blake3 " (trimHdrWs mv) with
                      | none => exact ⟨"X-Bolt-Tree must start with blake3", rfl⟩
                      | some hex =>
                        cases hdt : isValidDigest hex with
                        | false => exact ⟨"invalid X-Bolt-Tree hex", by simp [hdt]⟩
                        | true =>
                          simp only [hdt, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                          cases fm.treeB3 with
                          | some _ => exact ⟨"duplicate X-Bolt-Tree header", rfl⟩
                          | none => exact ih { fm with treeB3 := some hex } hfm
                    | false =>
                      simp only [Bool.false_eq_true, ↓reduceIte]
                      cases (lowerString mn == "x-bolt-parent") with
                      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih fm hfm
                      | true =>
                        simp only [↓reduceIte]
                        cases stripPrefix "blake3 " (trimHdrWs mv) with
                        | none => exact ⟨"X-Bolt-Parent must start with blake3", rfl⟩
                        | some hex =>
                          cases hdp : isValidDigest hex with
                          | false => exact ⟨"invalid X-Bolt-Parent hex", by simp [hdp]⟩
                          | true =>
                            simp only [hdp, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                            exact ih { fm with parentB3sRev := hex :: fm.parentB3sRev } hfm
        exact hmid mid { f0 with commitB3 := some hex1 } rfl

end JjBolt.PatchHeaders
