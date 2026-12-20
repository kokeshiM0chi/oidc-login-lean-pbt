package validate

import (
	"crypto/sha256"
	"encoding/base64"
	"unicode/utf8"
)

// VerifierValid は、PKCE の code_verifier の形式を確かめる（RFC 7636 4.1）。
// 長さは 43〜128 文字で、使える文字は英数字と "-._~" だけ。
// Lean のモデル: Spec.validVerifier（spec/Spec/Verifier.lean）
func VerifierValid(v string) bool {
	n := utf8.RuneCountInString(v)
	if n < 43 || n > 128 {
		return false
	}
	for _, c := range v {
		if !unreserved(c) {
			return false
		}
	}
	return true
}

func unreserved(c rune) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// S256 は、code_verifier から code_challenge を作る（BASE64URL(SHA256(verifier))、パディングなし）。
func S256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ChallengeValid は、S256 の code_challenge の形式を確かめる。
// SHA-256 の 32 バイトを base64url にすると 43 文字になり、使う文字は unreserved に含まれる。
func ChallengeValid(c string) bool {
	if len(c) != 43 {
		return false
	}
	for _, r := range c {
		if !unreserved(r) || r == '.' || r == '~' {
			return false
		}
	}
	return true
}
