/-!
# PKCE の code_verifier（RFC 7636 4.1）

code-verifier = 43*128unreserved
unreserved    = ALPHA / DIGIT / "-" / "." / "_" / "~"
-/

namespace Spec

/-- RFC 3986 の unreserved な文字。 -/
def unreserved (c : Char) : Bool :=
  ('A' ≤ c && c ≤ 'Z') || ('a' ≤ c && c ≤ 'z') || ('0' ≤ c && c ≤ '9') ||
  c == '-' || c == '.' || c == '_' || c == '~'

/-- code_verifier の形式の検証。長さは文字数で数える。 -/
def validVerifier (s : String) : Bool :=
  43 ≤ s.length && s.length ≤ 128 && s.toList.all unreserved

/-- 検証を通る ⇔ 長さが 43〜128 で、すべての文字が unreserved。 -/
theorem validVerifier_iff (s : String) :
    validVerifier s = true ↔
      43 ≤ s.length ∧ s.length ≤ 128 ∧ ∀ c ∈ s.toList, unreserved c = true := by
  simp [validVerifier, and_assoc]

/-- unreserved な文字は ASCII（コードポイントが 128 未満）。 -/
theorem unreserved_ascii (c : Char) (h : unreserved c = true) : c.toNat < 128 := by
  simp only [unreserved, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  rcases h with ((((((⟨_, h⟩ | ⟨_, h⟩) | ⟨_, h⟩) | h) | h) | h) | h)
  all_goals first
    | (subst h; decide)
    | (simp only [Char.le_def] at h; simp only [Char.toNat]; revert h; generalize c.val = v; intro h
       simp [UInt32.le_iff_toNat_le] at h; omega)

/-- 検証を通る code_verifier は、すべての文字が ASCII。 -/
theorem validVerifier_ascii (s : String) (h : validVerifier s = true) :
    ∀ c ∈ s.toList, c.toNat < 128 := by
  intro c hc
  exact unreserved_ascii c (((validVerifier_iff s).mp h).2.2 c hc)

end Spec
