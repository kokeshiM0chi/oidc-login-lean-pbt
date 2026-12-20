// Package validate は、OIDC のログインで使う文字列の検証をまとめる。
// それぞれの関数は spec/ の Lean のモデルと同じ判定をする（validate_test.go の PBT で確かめる）。
package validate

import "strings"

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
		if strings.HasPrefix(r, loopback) && stripPort(uri) == r {
			return true
		}
	}
	return false
}

// stripPort は、"http://127.0.0.1:<数字1文字以上><残り>" の形で、
// 残りが空か "/" で始まるときだけ、":<数字>" を取り除く。それ以外はそのまま返す。
func stripPort(uri string) string {
	rest, ok := strings.CutPrefix(uri, loopback+":")
	if !ok {
		return uri
	}
	i := 0
	for i < len(rest) && '0' <= rest[i] && rest[i] <= '9' {
		i++
	}
	if i == 0 {
		return uri
	}
	if path := rest[i:]; path == "" || path[0] == '/' {
		return loopback + path
	}
	return uri
}
