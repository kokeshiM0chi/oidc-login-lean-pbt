// pkce-demo は、PKCE が認可コードの横取りを防ぐことを、学習用の OP に対して確かめる。
// 先に OP-A を起動しておく（make op-a）。
//
//	go run ./cmd/pkce-demo
//
// 1. 攻撃者が認可コードを横取りし、自分で作った code_verifier で引き換えようとする → 失敗する
// 2. 正しいアプリが、自分の code_verifier で引き換える → ID トークンを受け取れる
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/kokeshiM0chi/oidc-login-lean-pbt/validate"
)

const (
	clientID    = "demo-rp"
	redirectURI = "http://localhost:8080/callback"
)

var (
	op       = flag.String("op", "http://localhost:9001", "OP の issuer")
	user     = flag.String("user", "alice", "OP にログインするユーザー名")
	password = flag.String("password", "alice-pass", "そのユーザーのパスワード")
)

// リダイレクトを追わずに、Location を読めるようにする。
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

func main() {
	flag.Parse()

	fmt.Println("== 1. 攻撃者が認可コードを横取りする ==")
	verifier := newVerifier()
	fmt.Printf("正しいアプリの code_verifier（アプリの中だけにある）: %s\n", verifier)
	fmt.Printf("OP に送る code_challenge = S256(code_verifier): %s\n", validate.S256(verifier))
	code := login(verifier)
	fmt.Printf("ブラウザのリダイレクトで届いた認可コード（これを横取りされた）: %s\n", code)
	attacker := newVerifier()
	fmt.Printf("攻撃者は code_verifier を知らないので、自分で作ったもので引き換える: %s\n", attacker)
	status, body := exchange(code, attacker)
	fmt.Printf("トークンエンドポイントの応答: %d %s\n", status, body)

	fmt.Println()
	fmt.Println("== 2. 正しいアプリが引き換える ==")
	verifier = newVerifier()
	code = login(verifier)
	fmt.Printf("認可コード: %s\n", code)
	status, body = exchange(code, verifier)
	var tok struct {
		IDToken string `json:"id_token"`
	}
	json.Unmarshal([]byte(body), &tok)
	fmt.Printf("トークンエンドポイントの応答: %d（ID トークンの先頭 40 文字: %s...）\n", status, tok.IDToken[:40])
}

// newVerifier は、ランダムな code_verifier を作る（32 バイトを base64url にした 43 文字）。
func newVerifier() string {
	b := make([]byte, 32)
	rand.Read(b)
	v := base64.RawURLEncoding.EncodeToString(b)
	if !validate.VerifierValid(v) {
		log.Fatalf("code_verifier の形式が正しくない: %s", v)
	}
	return v
}

// login は、OP にログインし、redirect_uri に届いた認可コードを返す。
// ブラウザで /authorize のログイン画面を開く代わりに、認可リクエストのパラメータと
// ユーザー名・パスワードを、ログイン画面のフォームの送信先 /login に直接送る（OP は /login でもすべて検証し直す）。
func login(verifier string) string {
	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid"},
		"state":                 {"demo-state"},
		"nonce":                 {"demo-nonce"},
		"code_challenge":        {validate.S256(verifier)},
		"code_challenge_method": {"S256"},
		"username":              {*user},
		"password":              {*password},
	}
	resp, err := client.PostForm(*op+"/login", form)
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		log.Fatalf("認可コードを受け取れない: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.Query().Get("code")
}

// exchange は、認可コードと code_verifier をトークンエンドポイントに送る。
func exchange(code, verifier string) (int, string) {
	resp, err := client.PostForm(*op+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}
