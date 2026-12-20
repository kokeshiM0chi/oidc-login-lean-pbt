package validate

// URI の生成器の作り方で、PBT がバグを見つけられる割合がどう変わるかを測る。
// MEASURE=1 のときだけ動かす（make measure）。

import (
	"os"
	"testing"

	"pgregory.net/rapid"
)

// 最初の生成器: 部品をそれぞれ独立に選ぶ（今の genURI に変える前のもの）。
func genURIOld() *rapid.Generator[string] {
	parts := rapid.Custom(func(t *rapid.T) string {
		scheme := rapid.SampledFrom([]string{"https://", "http://", "HTTP://", "http:/", ""}).Draw(t, "scheme")
		user := rapid.SampledFrom([]string{"", "evil@", "a:b@"}).Draw(t, "user")
		host := rapid.SampledFrom([]string{
			"app.example.com", "APP.example.com", "app.example.com.evil.com",
			"localhost", "127.0.0.1", "127.0.0.1.evil.com", "127.0.0.2", "[::1]", "evil.com",
		}).Draw(t, "host")
		port := rapid.SampledFrom([]string{"", ":", ":0", ":80", ":8080", ":51234", ":65536", ":8a", ":80@evil.com"}).Draw(t, "port")
		path := rapid.SampledFrom([]string{"/callback", "", "/", "/callback/", "/Callback", "/callback/../x", "/%63allback", "//evil.com"}).Draw(t, "path")
		query := rapid.SampledFrom([]string{"", "?", "?next=https://evil.com", "#frag"}).Draw(t, "query")
		return scheme + user + host + port + path + query
	})
	random := rapid.StringMatching(`[ -~]{0,40}`)
	return rapid.OneOf(parts, parts, parts, random)
}

// TestMeasureOld は、最初の生成器で、net/url に書き換えた実装を Lean のモデルと比べる。
func TestMeasureOld(t *testing.T) {
	if os.Getenv("MEASURE") == "" {
		t.Skip()
	}
	rapid.Check(t, func(t *rapid.T) {
		regs := rapid.SliceOfNDistinct(rapid.SampledFrom(registeredPool), 0, 3, rapid.ID).Draw(t, "registered")
		uri := genURIOld().Draw(t, "uri")
		if redirectAllowedNetURL(regs, uri) != (ask(t, append([]string{"redirect", uri}, regs...)...) == "true") {
			t.Fatalf("RedirectAllowed(%q, %q) の判定が Lean のモデルと違う", regs, uri)
		}
	})
}

// TestMeasureNew は、今の生成器（genURI）で、同じ実装を Lean のモデルと比べる。
func TestMeasureNew(t *testing.T) {
	if os.Getenv("MEASURE") == "" {
		t.Skip()
	}
	checkRedirectMatchesLean(t, redirectAllowedNetURL)
}
