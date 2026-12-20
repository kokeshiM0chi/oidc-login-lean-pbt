// op は、学習用の最小の OpenID Provider（OP）。
// 認可コードフロー + PKCE（S256）だけに対応し、ID トークンを RS256 で署名して返す。
// マルチログインを試すため、issuer とポートを変えて複数起動できる。
//
//	go run ./cmd/op -addr :9001 -issuer http://localhost:9001 -name OP-A
//	go run ./cmd/op -addr :9002 -issuer http://localhost:9002 -name OP-B
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"flag"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/kokeshiM0chi/oidc-login-lean-pbt/validate"
)

// client は、OP に登録済みの RP。PKCE を使う公開クライアントなので、シークレットはない。
type client struct {
	redirectURIs []string
}

var clients = map[string]client{
	"demo-rp": {redirectURIs: []string{
		"http://localhost:8080/callback",
		"http://127.0.0.1/callback", // ネイティブアプリ用。ポート番号は任意（RFC 8252 7.3）
	}},
}

// authRequest は、検証済みの認可リクエスト。
type authRequest struct {
	ClientID, RedirectURI, State, Nonce, Challenge string
}

// authCode は、発行した認可コードに結び付けて覚えておく情報。
type authCode struct {
	req     authRequest
	subject string
	name    string
	expires time.Time
}

type server struct {
	issuer, name         string
	user, password       string
	key                  *rsa.PrivateKey
	keyID                string
	signer               jose.Signer
	mu                   sync.Mutex
	codes                map[string]authCode
	loginPage, errorPage *template.Template
}

func main() {
	addr := flag.String("addr", ":9001", "待ち受けるアドレス")
	issuer := flag.String("issuer", "http://localhost:9001", "issuer（ID トークンの iss とコールバックの iss）")
	name := flag.String("name", "OP-A", "画面に出す OP の名前")
	user := flag.String("user", "alice", "ログインできるユーザー名")
	password := flag.String("password", "alice-pass", "そのユーザーのパスワード")
	flag.Parse()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	keyID := randomString(8)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: keyID}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{
		issuer: strings.TrimSuffix(*issuer, "/"), name: *name,
		user: *user, password: *password,
		key: key, keyID: keyID, signer: signer,
		codes:     map[string]authCode{},
		loginPage: template.Must(template.New("login").Parse(loginHTML)),
		errorPage: template.Must(template.New("error").Parse(errorHTML)),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET /jwks", s.jwks)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /token", s.token)
	log.Printf("%s: issuer %s を %s で起動しました（ユーザー %s / %s）", s.name, s.issuer, *addr, s.user, s.password)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func (s *server) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.issuer,
		"authorization_endpoint":                s.issuer + "/authorize",
		"token_endpoint":                        s.issuer + "/token",
		"jwks_uri":                              s.issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		// コールバックに iss を付ける（RFC 9207）。複数の OP を使う RP の mix-up 対策
		"authorization_response_iss_parameter_supported": true,
	})
}

func (s *server) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &s.key.PublicKey, KeyID: s.keyID, Algorithm: string(jose.RS256), Use: "sig"},
	}})
}

// parseAuthRequest は、認可リクエストを検証する。
// client_id と redirect_uri が正しくないときは、リダイレクトせずにエラー画面を出す（errPage）。
// それ以外の誤りは、redirect_uri にエラーを付けて返す（errCode）。
func parseAuthRequest(v url.Values) (req authRequest, errPage, errCode string) {
	req = authRequest{
		ClientID: v.Get("client_id"), RedirectURI: v.Get("redirect_uri"),
		State: v.Get("state"), Nonce: v.Get("nonce"), Challenge: v.Get("code_challenge"),
	}
	c, ok := clients[req.ClientID]
	if !ok {
		return req, "client_id が登録されていません", ""
	}
	// 登録していない URI にリダイレクトすると、認可コードが攻撃者に渡る（オープンリダイレクト）
	if !validate.RedirectAllowed(c.redirectURIs, req.RedirectURI) {
		return req, "redirect_uri が登録されていません", ""
	}
	switch {
	case v.Get("response_type") != "code":
		return req, "", "unsupported_response_type"
	case !strings.Contains(" "+v.Get("scope")+" ", " openid "):
		return req, "", "invalid_scope"
	case v.Get("code_challenge_method") != "S256" || !validate.ChallengeValid(req.Challenge):
		return req, "", "invalid_request"
	}
	return req, "", ""
}

func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	s.handleAuth(w, r.URL.Query(), "")
}

func (s *server) handleAuth(w http.ResponseWriter, v url.Values, message string) {
	req, errPage, errCode := parseAuthRequest(v)
	if errPage != "" {
		w.WriteHeader(http.StatusBadRequest)
		s.errorPage.Execute(w, map[string]string{"Name": s.name, "Message": errPage})
		return
	}
	if errCode != "" {
		s.redirectBack(w, req, url.Values{"error": {errCode}})
		return
	}
	s.loginPage.Execute(w, map[string]any{
		"Name": s.name, "Message": message, "Params": v,
	})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	params := url.Values{}
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
		params.Set(k, r.PostForm.Get(k))
	}
	// フォームの hidden の値は書き換えられるので、もう一度すべて検証する
	req, errPage, errCode := parseAuthRequest(params)
	if errPage != "" || errCode != "" {
		s.handleAuth(w, params, "")
		return
	}
	if r.PostForm.Get("username") != s.user || r.PostForm.Get("password") != s.password {
		s.handleAuth(w, params, "ユーザー名かパスワードが違います")
		return
	}
	code := randomString(32)
	s.mu.Lock()
	s.codes[code] = authCode{req: req, subject: s.user, name: s.user + " (" + s.name + ")", expires: time.Now().Add(time.Minute)}
	s.mu.Unlock()
	s.redirectBack(w, req, url.Values{"code": {code}})
}

// redirectBack は、redirect_uri に結果を付けてリダイレクトする。state と iss も付ける。
func (s *server) redirectBack(w http.ResponseWriter, req authRequest, q url.Values) {
	q.Set("state", req.State)
	q.Set("iss", s.issuer)
	w.Header().Set("Location", req.RedirectURI+"?"+q.Encode())
	w.WriteHeader(http.StatusFound)
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	code := r.PostForm.Get("code")
	s.mu.Lock()
	ac, ok := s.codes[code]
	delete(s.codes, code) // 認可コードは 1 回だけ使える
	s.mu.Unlock()
	verifier := r.PostForm.Get("code_verifier")
	if !ok || time.Now().After(ac.expires) ||
		r.PostForm.Get("client_id") != ac.req.ClientID ||
		r.PostForm.Get("redirect_uri") != ac.req.RedirectURI ||
		!validate.VerifierValid(verifier) ||
		validate.S256(verifier) != ac.req.Challenge {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	idToken, err := jwt.Signed(s.signer).Claims(map[string]any{
		"iss":   s.issuer,
		"sub":   ac.subject,
		"aud":   ac.req.ClientID,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"nonce": ac.req.Nonce,
		"name":  ac.name,
	}).Serialize()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": randomString(32),
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     idToken,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

const loginHTML = `<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>{{.Name}} ログイン</title></head>
<body>
<h1>{{.Name}} にログイン</h1>
{{if .Message}}<p style="color:#b00">{{.Message}}</p>{{end}}
<form method="post" action="/login">
{{range $k, $v := .Params}}{{range $v}}<input type="hidden" name="{{$k}}" value="{{.}}">{{end}}{{end}}
<p><label>ユーザー名 <input name="username" autocomplete="username"></label></p>
<p><label>パスワード <input name="password" type="password" autocomplete="current-password"></label></p>
<p><button type="submit">ログイン</button></p>
</form>
</body></html>`

const errorHTML = `<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>{{.Name}} エラー</title></head>
<body><h1>{{.Name}}: リクエストを受け付けられません</h1><p>{{.Message}}</p></body></html>`
