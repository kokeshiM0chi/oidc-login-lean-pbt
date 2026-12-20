package validate

// Pending は、進行中のログイン。どの OP（issuer）で始めたかを覚えておく。
type Pending struct {
	State  string
	Issuer string
}

// ResolveCallback は、コールバックの state と iss（RFC 9207）を照合する。
// state が一致する最初のログインを探し、state が空でなく、
// iss がそのログインを始めた OP の issuer と一致すれば、その番号を返す。
// 複数の OP を使うときの mix-up 攻撃（RFC 9700 4.4）への対策。
// Lean のモデル: Spec.resolveCallback（spec/Spec/Callback.lean）
func ResolveCallback(pending []Pending, state, iss string) (int, bool) {
	for i, p := range pending {
		if p.State == state {
			if p.State != "" && p.Issuer == iss {
				return i, true
			}
			return 0, false
		}
	}
	return 0, false
}
