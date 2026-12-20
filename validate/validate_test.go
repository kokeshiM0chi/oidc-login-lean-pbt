package validate

import (
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// ---- 例示テスト ----

var registered = []string{
	"https://app.example.com/callback",
	"http://localhost:8080/callback",
	"http://127.0.0.1/callback",
}

func TestRedirectAllowed_Examples(t *testing.T) {
	cases := []struct {
		uri  string
		want bool
	}{
		{"https://app.example.com/callback", true},
		{"http://localhost:8080/callback", true},
		{"http://127.0.0.1:51234/callback", true}, // ループバックはポートが違ってもよい
		{"https://app.example.com/callback/", false},
		{"https://app.example.com.evil.com/callback", false},
		{"http://localhost:9999/callback", false}, // localhost はループバックの例外の対象外
		{"http://127.0.0.1:80@evil.com/callback", false},
	}
	for _, c := range cases {
		if got := RedirectAllowed(registered, c.uri); got != c.want {
			t.Errorf("RedirectAllowed(%q) = %v, want %v", c.uri, got, c.want)
		}
	}
}

func TestVerifierValid_Examples(t *testing.T) {
	cases := []struct {
		v    string
		want bool
	}{
		{strings.Repeat("a", 43), true},
		{strings.Repeat("a", 42), false},
		{strings.Repeat("a", 128), true},
		{strings.Repeat("a", 129), false},
		{"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", true}, // RFC 7636 付録 B の例
		{strings.Repeat("a", 42) + "+", false},
	}
	for _, c := range cases {
		if got := VerifierValid(c.v); got != c.want {
			t.Errorf("VerifierValid(%q) = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestS256_RFC7636Example(t *testing.T) {
	// RFC 7636 付録 B
	if got := S256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("S256 = %s", got)
	}
}

// ---- プロパティベーステスト（Lean のモデルと比べる） ----

// 登録済みの URI の候補。
var registeredPool = []string{
	"https://app.example.com/callback",
	"http://localhost:8080/callback",
	"http://127.0.0.1/callback",
	"http://127.0.0.1",
	"http://127.0.0.1:8080/callback",
}

// uriParts は、URI を部品に分けたもの。scheme + user + host + port + path + query の順に並べる。
type uriParts struct {
	scheme, host, port, path string
}

var poolParts = map[string]uriParts{
	"https://app.example.com/callback": {"https://", "app.example.com", "", "/callback"},
	"http://localhost:8080/callback":   {"http://", "localhost", ":8080", "/callback"},
	"http://127.0.0.1/callback":        {"http://", "127.0.0.1", "", "/callback"},
	"http://127.0.0.1":                 {"http://", "127.0.0.1", "", ""},
	"http://127.0.0.1:8080/callback":   {"http://", "127.0.0.1", ":8080", "/callback"},
}

// keepOr は、元の部品をそのまま使うか、紛らわしい部品に変える。
func keepOr(orig string, variants ...string) *rapid.Generator[string] {
	return rapid.OneOf(rapid.Just(orig), rapid.Just(orig), rapid.SampledFrom(variants))
}

// genURI は、登録済みの URI を少しだけ変えた、紛らわしい URI を作る。
// ときどき、まったくランダムな文字列も混ぜる。
func genURI(regs []string) *rapid.Generator[string] {
	near := rapid.Custom(func(t *rapid.T) string {
		pool := regs
		if len(pool) == 0 {
			pool = registeredPool
		}
		b := poolParts[rapid.SampledFrom(pool).Draw(t, "base")]
		scheme := keepOr(b.scheme, "https://", "http://", "HTTP://", "http:/", "").Draw(t, "scheme")
		user := keepOr("", "evil@", "a:b@").Draw(t, "user")
		host := keepOr(b.host, "APP.example.com", "app.example.com.evil.com", "127.0.0.1.evil.com",
			"127.0.0.2", "localhost", "[::1]", "evil.com").Draw(t, "host")
		port := keepOr(b.port, "", ":", ":0", ":80", ":8080", ":51234", ":65536", ":8a", ":80@evil.com").Draw(t, "port")
		path := keepOr(b.path, "", "/", "/callback/", "/Callback", "/callback/../x", "/%63allback", "//evil.com").Draw(t, "path")
		query := keepOr("", "?", "?next=https://evil.com", "#frag").Draw(t, "query")
		return scheme + user + host + port + path + query
	})
	random := rapid.StringMatching(`[ -~]{0,40}`)
	return rapid.OneOf(near, near, near, random)
}

// checkRedirectMatchesLean は、redirect_uri の検証の実装 allowed が、Lean のモデルと同じ判定をするかを確かめる。
func checkRedirectMatchesLean(t *testing.T, allowed func([]string, string) bool) {
	rapid.Check(t, func(t *rapid.T) {
		regs := rapid.SliceOfNDistinct(rapid.SampledFrom(registeredPool), 0, 3, rapid.ID).Draw(t, "registered")
		uri := genURI(regs).Draw(t, "uri")
		got := allowed(regs, uri)
		want := ask(t, append([]string{"redirect", uri}, regs...)...) == "true"
		if got != want {
			t.Fatalf("RedirectAllowed(%q, %q) = %v, Lean のモデルは %v", regs, uri, got, want)
		}
	})
}

func TestRedirectAllowed_MatchesLean(t *testing.T) {
	checkRedirectMatchesLean(t, RedirectAllowed)
}

var (
	unreservedRunes = []rune("ABCXYZabcxyz0189-._~")
	trickyRunes     = []rune("+/= é日ａ") // unreserved ではない文字（空白、非 ASCII を含む）
)

// genVerifier は、紛らわしい code_verifier を作る。
// 正しい形式の code_verifier（境界の前後の 40〜131 文字）を作ってから、0〜2 文字だけ紛らわしい文字に変える。
// ときどき、まったくランダムな文字列も混ぜる。
func genVerifier() *rapid.Generator[string] {
	near := rapid.Custom(func(t *rapid.T) string {
		v := rapid.SliceOfN(rapid.RuneFrom(unreservedRunes), 40, 131).Draw(t, "base")
		changes := rapid.IntRange(0, 2).Draw(t, "changes")
		for range changes {
			pos := rapid.IntRange(0, len(v)-1).Draw(t, "pos")
			v[pos] = rapid.RuneFrom(trickyRunes).Draw(t, "tricky")
		}
		return string(v)
	})
	random := rapid.StringOfN(rapid.RuneFrom(append(append([]rune{}, unreservedRunes...), trickyRunes...)), 0, 140, -1)
	return rapid.OneOf(near, near, near, random)
}

// checkVerifierMatchesLean は、code_verifier の検証の実装 valid が、Lean のモデルと同じ判定をするかを確かめる。
func checkVerifierMatchesLean(t *testing.T, valid func(string) bool) {
	rapid.Check(t, func(t *rapid.T) {
		v := genVerifier().Draw(t, "verifier")
		got := valid(v)
		want := ask(t, "verifier", v) == "true"
		if got != want {
			t.Fatalf("VerifierValid(%q)（%d 文字、%d バイト）= %v, Lean のモデルは %v", v, len([]rune(v)), len(v), got, want)
		}
	})
}

func TestVerifierValid_MatchesLean(t *testing.T) {
	checkVerifierMatchesLean(t, VerifierValid)
}

// checkCallbackMatchesLean は、コールバックの照合の実装 resolve が、Lean のモデルと同じ判定をするかを確かめる。
// 進行中のログイン（0〜4 個）と、コールバックの state と iss を作る。
// state は、進行中のログインのどれかと同じものを選びやすくする。
// iss は、OP の issuer に紛らわしいもの（末尾の "/"）と空文字（iss が付いていない）を混ぜる。
func checkCallbackMatchesLean(t *testing.T, resolve func([]Pending, string, string) (int, bool)) {
	states := []string{"", "s1", "s2", "S1"}
	issuers := []string{"http://localhost:9001", "http://localhost:9002", "http://localhost:9001/"}
	rapid.Check(t, func(t *rapid.T) {
		pending := rapid.SliceOfN(rapid.Custom(func(t *rapid.T) Pending {
			return Pending{
				State:  rapid.SampledFrom(states).Draw(t, "state"),
				Issuer: rapid.SampledFrom(issuers).Draw(t, "issuer"),
			}
		}), 0, 4).Draw(t, "pending")
		state := rapid.SampledFrom(states).Draw(t, "callback state")
		if len(pending) > 0 && rapid.IntRange(0, 2).Draw(t, "use pending state") > 0 {
			state = pending[rapid.IntRange(0, len(pending)-1).Draw(t, "which")].State
		}
		iss := rapid.SampledFrom(append([]string{""}, issuers...)).Draw(t, "callback iss")

		fields := []string{"callback", state, iss}
		for _, p := range pending {
			fields = append(fields, p.State, p.Issuer)
		}
		want := ask(t, fields...)
		got := "none"
		if i, ok := resolve(pending, state, iss); ok {
			got = strconv.Itoa(i)
		}
		if got != want {
			t.Fatalf("ResolveCallback(%v, %q, %q) = %s, Lean のモデルは %s", pending, state, iss, got, want)
		}
	})
}

func TestResolveCallback_MatchesLean(t *testing.T) {
	checkCallbackMatchesLean(t, ResolveCallback)
}

// ---- プロパティベーステスト（Go の実装だけで確かめる） ----

// 形式の正しい code_verifier から作った code_challenge は、形式が正しい。
func TestS256_ChallengeValid(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := rapid.StringOfN(rapid.RuneFrom(unreservedRunes), 43, 128, -1).Draw(t, "verifier")
		if c := S256(v); !ChallengeValid(c) {
			t.Fatalf("S256(%q) = %q は形式が正しくない", v, c)
		}
	})
}
