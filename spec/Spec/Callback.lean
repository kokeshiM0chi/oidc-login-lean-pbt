/-!
# 複数の OP でログインするときの、コールバックの照合

RP は、ログインを始めるたびに「state と、どの OP（issuer）で始めたか」を保存しておく（`Pending`）。
OP からコールバックが来たら、`state` で保存しておいたログインを探し、
コールバックの `iss`（RFC 9207）が、そのログインを始めた OP の issuer と一致するときだけ受け付ける。

複数の OP を使う RP では、ある OP の応答を別の OP のものとして処理させる mix-up 攻撃がある
（RFC 9700 4.4）。`iss` の照合はその対策。
-/

namespace Spec

/-- 進行中のログイン。 -/
structure Pending where
  state : String
  issuer : String

/-- コールバックの照合。`state` が一致する最初のログインを探し、
`state` が空でなく、`iss` がそのログインの issuer と一致すれば、その番号を返す。 -/
def resolveCallback : List Pending → String → String → Option Nat
  | [], _, _ => none
  | p :: ps, state, iss =>
    if p.state = state then
      if p.state ≠ "" ∧ p.issuer = iss then some 0 else none
    else (resolveCallback ps state iss).map (· + 1)

/-- 受け付けたなら、返した番号のログインは、
`state` が一致し（空ではない）、`iss` がそのログインを始めた OP の issuer と一致する。 -/
theorem resolveCallback_sound (ps : List Pending) (state iss : String) (k : Nat)
    (h : resolveCallback ps state iss = some k) :
    ∃ p, ps[k]? = some p ∧ p.state = state ∧ state ≠ "" ∧ p.issuer = iss := by
  induction ps generalizing k with
  | nil => simp [resolveCallback] at h
  | cons p ps ih =>
    by_cases hs : p.state = state
    · by_cases hc : p.state ≠ "" ∧ p.issuer = iss
      · rw [resolveCallback, ite_eq_left hs, ite_eq_left hc, Option.some.injEq] at h
        subst h
        exact ⟨p, rfl, hs, hs ▸ hc.1, hc.2⟩
      · rw [resolveCallback, ite_eq_left hs, ite_eq_right hc] at h
        exact absurd h (by simp)
    · simp only [resolveCallback, hs, ite_false, Option.map_eq_some_iff] at h
      obtain ⟨j, hj, rfl⟩ := h
      obtain ⟨q, hq⟩ := ih j hj
      exact ⟨q, by simpa using hq.1, hq.2⟩

/-- 別の OP の issuer を名乗るコールバックは、state が合っていても受け付けない。 -/
theorem resolveCallback_rejects_other_issuer (p : Pending) (iss : String) (h : p.issuer ≠ iss) :
    resolveCallback [p] p.state iss = none := by
  simp [resolveCallback, h]

/-- どのログインも issuer が空でなければ、`iss` を付けずに来たコールバックは受け付けない。
（RFC 9207 に対応した OP だけを使うなら、`iss` のない応答は拒否しなければならない） -/
theorem resolveCallback_rejects_missing_iss (ps : List Pending) (state : String)
    (h : ∀ p ∈ ps, p.issuer ≠ "") :
    resolveCallback ps state "" = none := by
  cases hr : resolveCallback ps state "" with
  | none => rfl
  | some k =>
    obtain ⟨p, hp, _, _, hi⟩ := resolveCallback_sound ps state "" k hr
    exact absurd hi (h p (List.mem_of_getElem? hp))

end Spec
