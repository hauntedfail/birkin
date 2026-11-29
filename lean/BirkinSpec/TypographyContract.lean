/-
  BirkinSpec.TypographyContract — Formally verified global self-hosted
  multilingual (EN + JA) typography and font-loading invariants for Web/UI repos.

  Proves fail-closed properties:
  1. External font CDNs (Google Fonts, Typekit, etc.) are unconditionally rejected
     on Web/UI repositories (privacy-first self-hosted typography).
  2. Applying proportional metrics (`palt`) to body prose is rejected (headings only).
  3. When self-hosted font enforcement is active, every Web/UI repository must bundle
     and import both Latin and Japanese self-hosted fonts rather than falling back to
     unverified OS defaults.
-/

namespace BirkinSpec

structure TypographyEvidence where
  isWebUiRepo          : Bool
  requireSelfHosted    : Bool
  requireLatinFont     : Bool
  requireJapaneseFont  : Bool
  hasSelfHostedLatin   : Bool
  hasSelfHostedJapanese : Bool
  hasFontImportInEntry : Bool
  externalFontCdnCount : Nat
  bodyPaltCount        : Nat
  deriving DecidableEq, Repr

def typographyAdmitted (ev : TypographyEvidence) : Bool :=
  !ev.isWebUiRepo
  || (decide (ev.externalFontCdnCount = 0)
      && decide (ev.bodyPaltCount = 0)
      && (!ev.requireSelfHosted
          || (ev.hasFontImportInEntry
              && (!ev.requireLatinFont || ev.hasSelfHostedLatin)
              && (!ev.requireJapaneseFont || ev.hasSelfHostedJapanese))))

theorem typographyAdmitted_external_cdn_false (ev : TypographyEvidence)
    (hweb : ev.isWebUiRepo = true)
    (hcdn : ev.externalFontCdnCount > 0) :
    typographyAdmitted ev = false := by
  have hne : ev.externalFontCdnCount ≠ 0 := Nat.ne_of_gt hcdn
  simp [typographyAdmitted, hweb, hne]

theorem typographyAdmitted_body_palt_false (ev : TypographyEvidence)
    (hweb : ev.isWebUiRepo = true)
    (hpalt : ev.bodyPaltCount > 0) :
    typographyAdmitted ev = false := by
  have hne : ev.bodyPaltCount ≠ 0 := Nat.ne_of_gt hpalt
  simp [typographyAdmitted, hweb, hne]

theorem typographyAdmitted_missing_latin_false (ev : TypographyEvidence)
    (hweb : ev.isWebUiRepo = true)
    (hreq : ev.requireSelfHosted = true)
    (hlat : ev.requireLatinFont = true)
    (hno : ev.hasSelfHostedLatin = false) :
    typographyAdmitted ev = false := by
  simp [typographyAdmitted, hweb, hreq, hlat, hno]

theorem typographyAdmitted_missing_japanese_false (ev : TypographyEvidence)
    (hweb : ev.isWebUiRepo = true)
    (hreq : ev.requireSelfHosted = true)
    (hja : ev.requireJapaneseFont = true)
    (hno : ev.hasSelfHostedJapanese = false) :
    typographyAdmitted ev = false := by
  simp [typographyAdmitted, hweb, hreq, hja, hno]

theorem typographyAdmitted_missing_import_false (ev : TypographyEvidence)
    (hweb : ev.isWebUiRepo = true)
    (hreq : ev.requireSelfHosted = true)
    (hno : ev.hasFontImportInEntry = false) :
    typographyAdmitted ev = false := by
  simp [typographyAdmitted, hweb, hreq, hno]

theorem typographyAdmitted_sound (ev : TypographyEvidence)
    (hweb : ev.isWebUiRepo = true)
    (hreq : ev.requireSelfHosted = true)
    (hlat : ev.requireLatinFont = true)
    (hja : ev.requireJapaneseFont = true)
    (h : typographyAdmitted ev = true) :
    ev.externalFontCdnCount = 0
    ∧ ev.bodyPaltCount = 0
    ∧ ev.hasFontImportInEntry = true
    ∧ ev.hasSelfHostedLatin = true
    ∧ ev.hasSelfHostedJapanese = true := by
  unfold typographyAdmitted at h
  simp only [hweb, hreq, hlat, hja, Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1, h.1.2, h.2.1.1, h.2.1.2, h.2.2⟩

end BirkinSpec
