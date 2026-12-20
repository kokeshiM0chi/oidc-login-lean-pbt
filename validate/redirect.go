// Package validate は、OIDC のログインで使う文字列の検証をまとめる。
// それぞれの関数は spec/ の Lean のモデルと同じ判定をする（validate_test.go の PBT で確かめる）。
package validate

import (
	"net/url"
	"strings"
)

// loopback は、ポート番号の違いを許すループバックの URI の先頭（RFC 8252 7.3）。
const loopback = "http://127.0.0.1"

// RedirectAllowed は、redirect_uri を受け付けるかを返す。
// 登録済みの URI と完全一致するときだけ受け付ける。
// 例外として、ループバックの URI はポート番号だけ違ってもよい。
// Lean のモデル: Spec.redirectAllowed（spec/Spec/Redirect.lean）
func RedirectAllowed(registered []string, uri string) bool {
	for _, r := range registered {
		if r == uri {
			return true
		}
		if strings.HasPrefix(r, loopback) && sameLoopback(r, uri) {
			return true
		}
	}
	return false
}

// sameLoopback は、ホストが 127.0.0.1 で、パスが同じなら true を返す（ポートは見ない）。
// 文字列を手で切り出すのをやめ、net/url でパースして比べる。
func sameLoopback(registered, uri string) bool {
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
