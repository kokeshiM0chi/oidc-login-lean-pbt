// rp は、複数の OP でログインできる Relying Party（RP）。
// 1 つのセッションに、複数の OP のアカウントをつなげられる（マルチログイン）。
//
//	go run ./cmd/rp -providers op-a=http://localhost:9001,op-b=http://localhost:9002
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/kokeshiM0chi/oidc-login-lean-pbt/validate"
)

// provider は、ログインに使える OP 1 つ。
type provider struct {
	name     string
	issuer   string
	oauth2   oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// pendingLogin は、進行中のログイン。コールバックで照合するために覚えておく。
type pendingLogin struct {
	validate.Pending        // state と、ログインを始めた OP の issuer
	provider         string // OP の名前
	nonce            string
	codeVerifier     string // PKCE
}

// identity は、セッションにつないだ OP のアカウント。
type identity struct {
	Provider, Issuer, Subject, Name string
}

type session struct {
	pending    []pendingLogin
	identities []identity
}

type app struct {
	providers []*provider
	mu        sync.Mutex
	sessions  map[string]*session
	page      *template.Template
}

const maxPending = 10

func main() {
	addr := flag.String("addr", ":8080", "待ち受けるアドレス")
	base := flag.String("base", "http://localhost:8080", "RP の URL（redirect_uri は <base>/callback）")
	providers := flag.String("providers", "op-a=http://localhost:9001,op-b=http://localhost:9002", "名前=issuer をカンマ区切りで並べる")
	flag.Parse()

	a := &app{sessions: map[string]*session{}, page: template.Must(template.New("page").Parse(pageHTML))}
	for _, item := range strings.Split(*providers, ",") {
		name, issuer, ok := strings.Cut(item, "=")
		if !ok {
			log.Fatalf("-providers の形式が違います: %q", item)
		}
		p, err := discover(name, issuer, *base+"/callback")
		if err != nil {
			log.Fatalf("%s（%s）: %v", name, issuer, err)
		}
		a.providers = append(a.providers, p)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.index)
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("GET /callback", a.callback)
	mux.HandleFunc("POST /logout", a.logout)
	log.Printf("RP を %s で起動しました", *base)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

// discover は、OP の設定を取得する（OP の起動を少し待つ）。
func discover(name, issuer, redirectURL string) (*provider, error) {
	var op *oidc.Provider
	var err error
	for range 20 {
		if op, err = oidc.NewProvider(context.Background(), issuer); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	endpoint := op.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams // シークレットのない公開クライアント
	return &provider{
		name:   name,
		issuer: issuer,
		oauth2: oauth2.Config{
			ClientID:    "demo-rp",
			Endpoint:    endpoint,
			RedirectURL: redirectURL,
			Scopes:      []string{oidc.ScopeOpenID, "profile"},
		},
		verifier: op.Verifier(&oidc.Config{ClientID: "demo-rp"}),
	}, nil
}

func (a *app) providerByName(name string) *provider {
	for _, p := range a.providers {
		if p.name == name {
			return p
		}
	}
	return nil
}

// session は、Cookie のセッションを返す（なければ作る）。
func (a *app) session(w http.ResponseWriter, r *http.Request) *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, err := r.Cookie("sid"); err == nil {
		if s, ok := a.sessions[c.Value]; ok {
			return s
		}
	}
	id := randomString(32)
	s := &session{}
	a.sessions[id] = s
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return s
}

func (a *app) index(w http.ResponseWriter, r *http.Request) {
	s := a.session(w, r)
	a.mu.Lock()
	ids := append([]identity(nil), s.identities...)
	a.mu.Unlock()
	type view struct{ Name, Issuer string }
	var ps []view
	for _, p := range a.providers {
		ps = append(ps, view{p.name, p.issuer})
	}
	a.page.Execute(w, map[string]any{"Identities": ids, "Providers": ps, "Error": r.URL.Query().Get("error")})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	p := a.providerByName(r.URL.Query().Get("provider"))
	if p == nil {
		http.Error(w, "provider が違います", http.StatusBadRequest)
		return
	}
	s := a.session(w, r)
	pl := pendingLogin{
		Pending:      validate.Pending{State: randomString(16), Issuer: p.issuer},
		provider:     p.name,
		nonce:        randomString(16),
		codeVerifier: oauth2.GenerateVerifier(),
	}
	a.mu.Lock()
	s.pending = append(s.pending, pl)
	if len(s.pending) > maxPending {
		s.pending = s.pending[len(s.pending)-maxPending:]
	}
	a.mu.Unlock()
	http.Redirect(w, r, p.oauth2.AuthCodeURL(pl.State,
		oidc.Nonce(pl.nonce), oauth2.S256ChallengeOption(pl.codeVerifier)), http.StatusFound)
}

func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s := a.session(w, r)

	// state と iss を、進行中のログインと照合する（Lean のモデル: Spec.resolveCallback）
	a.mu.Lock()
	pending := make([]validate.Pending, len(s.pending))
	for i, pl := range s.pending {
		pending[i] = pl.Pending
	}
	i, ok := validate.ResolveCallback(pending, q.Get("state"), q.Get("iss"))
	var pl pendingLogin
	if ok {
		pl = s.pending[i]
		s.pending = append(s.pending[:i], s.pending[i+1:]...) // 同じ state は 1 回だけ使える
	}
	a.mu.Unlock()
	if !ok {
		a.fail(w, r, "state か iss が、進行中のログインと一致しません")
		return
	}
	if e := q.Get("error"); e != "" {
		a.fail(w, r, pl.provider+" がエラーを返しました: "+e)
		return
	}

	p := a.providerByName(pl.provider)
	token, err := p.oauth2.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(pl.codeVerifier))
	if err != nil {
		a.fail(w, r, "トークンを取得できません: "+err.Error())
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := p.verifier.Verify(r.Context(), raw) // 署名、iss、aud、exp を検証する
	if err != nil {
		a.fail(w, r, "ID トークンが正しくありません: "+err.Error())
		return
	}
	if idToken.Nonce != pl.nonce {
		a.fail(w, r, "nonce が一致しません")
		return
	}
	var claims struct {
		Name string `json:"name"`
	}
	idToken.Claims(&claims)

	a.mu.Lock()
	linked := false
	for _, id := range s.identities {
		if id.Issuer == idToken.Issuer && id.Subject == idToken.Subject {
			linked = true
		}
	}
	if !linked {
		s.identities = append(s.identities, identity{Provider: p.name, Issuer: idToken.Issuer, Subject: idToken.Subject, Name: claims.Name})
	}
	a.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusFound)
}

func (a *app) fail(w http.ResponseWriter, r *http.Request, msg string) {
	log.Printf("ログイン失敗: %s", msg)
	http.Redirect(w, r, "/?error="+template.URLQueryEscaper(msg), http.StatusFound)
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	s := a.session(w, r)
	a.mu.Lock()
	*s = session{}
	a.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusFound)
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprint("乱数を作れません: ", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

const pageHTML = `<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>マルチログインのデモ</title></head>
<body>
<h1>マルチログインのデモ（RP）</h1>
{{if .Error}}<p style="color:#b00">{{.Error}}</p>{{end}}
{{if .Identities}}
<h2>つないでいるアカウント</h2>
<table border="1" cellpadding="4">
<tr><th>OP</th><th>iss</th><th>sub</th><th>name</th></tr>
{{range .Identities}}<tr><td>{{.Provider}}</td><td>{{.Issuer}}</td><td>{{.Subject}}</td><td>{{.Name}}</td></tr>{{end}}
</table>
<form method="post" action="/logout"><p><button type="submit">ログアウト</button></p></form>
{{else}}<p>ログインしていません。</p>{{end}}
<h2>ログイン / アカウントを追加</h2>
<ul>{{range .Providers}}<li><a href="/login?provider={{.Name}}">{{.Name}}（{{.Issuer}}）でログイン</a></li>{{end}}</ul>
</body></html>`
