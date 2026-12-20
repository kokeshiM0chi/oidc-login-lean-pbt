/-!
# redirect_uri の検証

- 登録済みの URI と **完全一致** するときだけ受け付ける（OAuth 2.1、RFC 9700 4.1.3）。
- 例外: ループバック `http://127.0.0.1` の URI は、ポート番号だけ違ってもよい（RFC 8252 7.3）。
  登録は `http://127.0.0.1/callback` のようにポートなしで行い、
  リクエストでは `http://127.0.0.1:51234/callback` のように任意のポートを付けられる。

URI はパースせず、文字の並びとして扱う。
-/

namespace Spec

/-- ループバックの URI の先頭。 -/
def loopback : List Char := "http://127.0.0.1".toList

/-- 先頭の数字を 0 文字以上取り除く。 -/
def dropDigits : List Char → List Char
  | c :: t => if c.isDigit then dropDigits t else c :: t
  | [] => []

/-- パスの始まりとして正しいか: 空か、`/` で始まる。 -/
def pathStart (r : List Char) : Bool :=
  r.isEmpty || r.head? == some '/'

/-- ポート番号（数字 1 文字以上）を取り除いた残り。残りがパスの始まりのときだけ `some`。 -/
def afterPort : List Char → Option (List Char)
  | c :: t => if c.isDigit && pathStart (dropDigits t) then some (dropDigits t) else none
  | [] => none

/-- ループバックの URI から、`:` とポート番号を取り除く。それ以外の URI はそのまま。 -/
def stripPort (u : List Char) : List Char :=
  if loopback.isPrefixOf u then
    let d := u.drop loopback.length
    if d.head? = some ':' then
      match afterPort d.tail with
      | some rest => loopback ++ rest
      | none => u
    else u
  else u

/-- redirect_uri を受け付けるか。 -/
def redirectAllowed (registered : List String) (u : String) : Bool :=
  registered.any fun r =>
    r.toList == u.toList || (loopback.isPrefixOf r.toList && stripPort u.toList == r.toList)

/-! ## 性質 -/

theorem stripPort_of_not_prefix (u : List Char) (h : loopback.isPrefixOf u = false) :
    stripPort u = u := by
  simp [stripPort, h]

/-- ループバック以外の URI は、登録済みの URI と完全一致しない限り受け付けない。
つまり、登録していないホストへリダイレクトさせることはできない。 -/
theorem redirect_exact_unless_loopback (registered : List String) (u : String)
    (hl : loopback.isPrefixOf u.toList = false)
    (h : redirectAllowed registered u = true) :
    ∃ r ∈ registered, r.toList = u.toList := by
  simp only [redirectAllowed, List.any_eq_true, Bool.or_eq_true, beq_iff_eq,
    Bool.and_eq_true, stripPort_of_not_prefix _ hl] at h
  obtain ⟨r, hr, h | ⟨_, h⟩⟩ := h
  · exact ⟨r, hr, h⟩
  · exact ⟨r, hr, h.symm⟩

theorem dropDigits_spec (t : List Char) :
    ∃ ds, t = ds ++ dropDigits t ∧ ∀ c ∈ ds, c.isDigit = true := by
  induction t with
  | nil => exact ⟨[], by simp [dropDigits], by simp⟩
  | cons c t ih =>
    by_cases hc : c.isDigit = true
    · obtain ⟨ds, h1, h2⟩ := ih
      refine ⟨c :: ds, ?_, ?_⟩
      · simp only [dropDigits, hc, ite_true, List.cons_append]
        exact congrArg _ h1
      · intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with rfl | hx
        · exact hc
        · exact h2 x hx
    · exact ⟨[], by simp [dropDigits, hc], by simp⟩

theorem afterPort_spec (t rest : List Char) (h : afterPort t = some rest) :
    ∃ port, port ≠ [] ∧ (∀ c ∈ port, c.isDigit = true) ∧ t = port ++ rest ∧
      pathStart rest = true := by
  cases t with
  | nil => simp [afterPort] at h
  | cons c t' =>
    by_cases hb : (c.isDigit && pathStart (dropDigits t')) = true
    · simp only [afterPort, hb, ite_true, Option.some.injEq] at h
      subst h
      simp only [Bool.and_eq_true] at hb
      obtain ⟨ds, h1, h2⟩ := dropDigits_spec t'
      refine ⟨c :: ds, by simp, ?_, ?_, hb.2⟩
      · intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with rfl | hx
        · exact hb.1
        · exact h2 x hx
      · rw [List.cons_append, ← h1]
    · simp [afterPort, hb] at h

/-- ループバックの URI でポートを取り除いたときは、
`http://127.0.0.1:<数字1文字以上><残り>` の形で、残りは空か `/` で始まる。 -/
theorem stripPort_changed (u : List Char) (h : stripPort u ≠ u) :
    ∃ port rest, port ≠ [] ∧ (∀ c ∈ port, c.isDigit = true) ∧ pathStart rest = true ∧
      u = loopback ++ ':' :: (port ++ rest) ∧ stripPort u = loopback ++ rest := by
  unfold stripPort at h ⊢
  by_cases hp : loopback.isPrefixOf u = true
  · have hu : loopback ++ u.drop loopback.length = u :=
      List.prefix_iff_eq_append.mp (List.isPrefixOf_iff_prefix.mp hp)
    rw [ite_eq_left hp] at h ⊢
    dsimp only at h ⊢
    revert h hu
    generalize u.drop loopback.length = d
    intro h hu
    by_cases hc : d.head? = some ':'
    · rw [ite_eq_left hc] at h ⊢
      have hd : d = ':' :: d.tail := by
        cases d with
        | nil => simp at hc
        | cons x t => simp at hc; subst hc; rfl
      cases ha : afterPort d.tail with
      | none => rw [ha] at h; exact absurd rfl h
      | some rest =>
        obtain ⟨port, h1, h2, h3, h4⟩ := afterPort_spec _ rest ha
        refine ⟨port, rest, h1, h2, h4, ?_, rfl⟩
        rw [← hu, hd, h3]
    · rw [ite_eq_right hc] at h; exact absurd rfl h
  · rw [ite_eq_right hp] at h; exact absurd rfl h

/-- 完全一致しないのに受け付けるのは、ループバックの URI のポート番号だけが違う場合に限る。
そのときも、ポートの後ろは空か `/` で始まる（`http://127.0.0.1:80@evil.com` などは受け付けない）。 -/
theorem redirect_loopback_port_only (registered : List String) (u : String)
    (h : redirectAllowed registered u = true)
    (hne : ∀ r ∈ registered, r.toList ≠ u.toList) :
    ∃ r ∈ registered, ∃ port rest, port ≠ [] ∧ (∀ c ∈ port, c.isDigit = true) ∧
      pathStart rest = true ∧
      u.toList = loopback ++ ':' :: (port ++ rest) ∧ r.toList = loopback ++ rest := by
  simp only [redirectAllowed, List.any_eq_true, Bool.or_eq_true, beq_iff_eq,
    Bool.and_eq_true] at h
  obtain ⟨r, hr, h | ⟨_, h⟩⟩ := h
  · exact absurd h (hne r hr)
  · have hch : stripPort u.toList ≠ u.toList := by
      rw [h]; exact hne r hr
    obtain ⟨port, rest, h1, h2, h3, h4, h5⟩ := stripPort_changed u.toList hch
    exact ⟨r, hr, port, rest, h1, h2, h3, h4, by rw [← h, h5]⟩

/-! ## 受け付けるべきものは受け付ける

上の 2 つの定理は「危ないものは受け付けない」側だけを言っている。
何も受け付けない検証でも満たしてしまうので、反対側も証明しておく。 -/

/-- 登録済みの URI そのものは受け付ける。 -/
theorem redirect_allows_registered (registered : List String) (r : String) (h : r ∈ registered) :
    redirectAllowed registered r = true := by
  simp only [redirectAllowed, List.any_eq_true, Bool.or_eq_true, beq_iff_eq]
  exact ⟨r, h, Or.inl rfl⟩

theorem dropDigits_append (ds rest : List Char) (hd : ∀ c ∈ ds, c.isDigit = true)
    (hr : pathStart rest = true) : dropDigits (ds ++ rest) = rest := by
  induction ds with
  | nil =>
    cases rest with
    | nil => rfl
    | cons c t =>
      simp only [pathStart, List.isEmpty_cons, List.head?_cons, Bool.false_or, beq_iff_eq,
        Option.some.injEq] at hr
      subst hr
      simp [dropDigits]
  | cons c ds ih =>
    simp only [List.mem_cons, forall_eq_or_imp] at hd
    simp only [List.cons_append, dropDigits, hd.1, ite_true]
    exact ih hd.2

/-- ループバックの URI として登録したものは、ポート番号（数字 1 文字以上）を付けても受け付ける。 -/
theorem redirect_allows_loopback_port (registered : List String) (r u : String)
    (port rest : List Char) (hreg : r ∈ registered)
    (hp : port ≠ []) (hd : ∀ c ∈ port, c.isDigit = true) (hrest : pathStart rest = true)
    (hr : r.toList = loopback ++ rest) (hu : u.toList = loopback ++ ':' :: (port ++ rest)) :
    redirectAllowed registered u = true := by
  have hpre : loopback.isPrefixOf r.toList = true := by
    rw [hr]; exact List.isPrefixOf_iff_prefix.mpr (List.prefix_append _ _)
  have hstrip : stripPort u.toList = r.toList := by
    obtain ⟨c, cs, rfl⟩ : ∃ c cs, port = c :: cs := by
      cases port with
      | nil => exact absurd rfl hp
      | cons c cs => exact ⟨c, cs, rfl⟩
    simp only [List.mem_cons, forall_eq_or_imp] at hd
    have hap : afterPort (c :: (cs ++ rest)) = some rest := by
      simp [afterPort, hd.1, dropDigits_append cs rest hd.2 hrest, hrest]
    have hpu : loopback.isPrefixOf u.toList = true := by
      rw [hu]; exact List.isPrefixOf_iff_prefix.mpr (List.prefix_append _ _)
    have hdrop : u.toList.drop loopback.length = ':' :: (c :: (cs ++ rest)) := by
      rw [hu]; simp
    unfold stripPort
    rw [ite_eq_left hpu]
    dsimp only
    rw [hdrop]
    simp [hap, hr]
  simp only [redirectAllowed, List.any_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.and_eq_true]
  exact ⟨r, hreg, Or.inr ⟨hpre, hstrip⟩⟩

end Spec
