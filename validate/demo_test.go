package validate

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"unicode"
)

// わざとバグを入れた実装を、Lean のモデルと比べるデモ。
// 違反が見つかってテストが落ちるので、PBT_DEMO=1 のときだけ動かす。
//
//	PBT_DEMO=1 go test -run TestDemo_Redirect ./validate/   # make demo
//	PBT_DEMO=1 go test -run TestDemo_Verifier ./validate/   # make demo-pkce
//	PBT_DEMO=1 go test -run TestDemo_Callback ./validate/   # make demo-callback

// redirectAllowedNetURL は、RedirectAllowed のループバックの比較を、
// 文字列の切り出しから net/url のパースに書き換えたもの（ホストとパスだけを比べ、ポートは見ない）。
func redirectAllowedNetURL(registered []string, uri string) bool {
	for _, r := range registered {
		if r == uri {
			return true
		}
		if strings.HasPrefix(r, loopback) && sameLoopbackNetURL(r, uri) {
			return true
		}
	}
	return false
}

func sameLoopbackNetURL(registered, uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	r, err := url.Parse(registered)
	if err != nil {
		return false
	}
	return u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Path == r.Path
}

func TestDemo_RedirectNetURL_MatchesLean(t *testing.T) {
	if os.Getenv("PBT_DEMO") == "" {
		t.Skip("PBT_DEMO=1 で実行すると、Lean のモデルとの食い違いが表示される")
	}
	checkRedirectMatchesLean(t, redirectAllowedNetURL)
}

// verifierValidUnicode は、VerifierValid の文字の判定を、
// unicode.IsLetter と unicode.IsDigit で書き直したもの（長さは len でバイト数を数える）。
func verifierValidUnicode(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("-._~", c) {
			return false
		}
	}
	return true
}

func TestDemo_VerifierUnicode_MatchesLean(t *testing.T) {
	if os.Getenv("PBT_DEMO") == "" {
		t.Skip("PBT_DEMO=1 で実行すると、Lean のモデルとの食い違いが表示される")
	}
	checkVerifierMatchesLean(t, verifierValidUnicode)
}

// resolveCallbackOptionalIss は、ResolveCallback を「iss が付いていなければ、iss の照合を飛ばす」ように書き換えたもの。
// RFC 9207 に対応していない OP との互換性のつもりで入れがちな分岐。
func resolveCallbackOptionalIss(pending []Pending, state, iss string) (int, bool) {
	for i, p := range pending {
		if p.State == state {
			if p.State != "" && (iss == "" || p.Issuer == iss) {
				return i, true
			}
			return 0, false
		}
	}
	return 0, false
}

func TestDemo_CallbackOptionalIss_MatchesLean(t *testing.T) {
	if os.Getenv("PBT_DEMO") == "" {
		t.Skip("PBT_DEMO=1 で実行すると、Lean のモデルとの食い違いが表示される")
	}
	checkCallbackMatchesLean(t, resolveCallbackOptionalIss)
}
