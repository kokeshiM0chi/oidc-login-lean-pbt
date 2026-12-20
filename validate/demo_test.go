package validate

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

// わざとバグを入れた実装を、Lean のモデルと比べるデモ。
// 違反が見つかってテストが落ちるので、PBT_DEMO=1 のときだけ動かす。
//
//	PBT_DEMO=1 go test -run TestDemo ./validate/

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
