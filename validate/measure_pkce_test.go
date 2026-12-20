package validate

// code_verifier の生成器の作り方で、PBT がバグを見つけられる割合がどう変わるかを測る。
// MEASURE=1 のときだけ動かす（make measure-pkce）。

import (
	"os"
	"testing"

	"pgregory.net/rapid"
)

// 最初の生成器: 文字を 1 文字ずつ独立に選ぶ（今の genVerifier に変える前のもの）。
func genVerifierOld() *rapid.Generator[string] {
	chars := rapid.OneOf(
		rapid.RuneFrom([]rune("ABCXYZabcxyz0189-._~")),
		rapid.RuneFrom([]rune("+/= é日ａ")),
	)
	return rapid.StringOfN(chars, 0, 140, -1)
}

// TestMeasureVerifierOld は、最初の生成器で、unicode で書き換えた実装を Lean のモデルと比べる。
func TestMeasureVerifierOld(t *testing.T) {
	if os.Getenv("MEASURE") == "" {
		t.Skip()
	}
	rapid.Check(t, func(t *rapid.T) {
		v := genVerifierOld().Draw(t, "verifier")
		if verifierValidUnicode(v) != (ask(t, "verifier", v) == "true") {
			t.Fatalf("VerifierValid(%q) の判定が Lean のモデルと違う", v)
		}
	})
}

// TestMeasureVerifierNew は、今の生成器（genVerifier）で、同じ実装を Lean のモデルと比べる。
func TestMeasureVerifierNew(t *testing.T) {
	if os.Getenv("MEASURE") == "" {
		t.Skip()
	}
	checkVerifierMatchesLean(t, verifierValidUnicode)
}
