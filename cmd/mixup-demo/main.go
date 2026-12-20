// mixup-demo は、マルチログインの RP が mix-up 攻撃の応答を拒否することを確かめる。
// 先に OP-A、OP-B、RP を起動しておく（make op-a、make op-b、make rp）。
//
//	go run ./cmd/mixup-demo
//
// OP-B を「攻撃者が用意した OP」とみなす。
//  1. 正常なログイン: OP-A でログインを始め、OP-A から応答が返る → 受け付ける
//  2. mix-up 攻撃: OP-B でログインを始めたのに、攻撃者がユーザーを OP-A に送り、OP-A から応答が返る → 拒否する
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
)

var (
	rp       = flag.String("rp", "http://localhost:8080", "RP の URL")
	opA      = flag.String("op-a", "http://localhost:9001", "OP-A（正しい OP）の issuer")
	user     = flag.String("user", "alice", "OP-A にログインするユーザー名")
	password = flag.String("password", "alice-pass", "そのユーザーのパスワード")
)

func main() {
	flag.Parse()

	fmt.Println("== 1. 正常なログイン（OP-A で始めて、OP-A から応答が返る） ==")
	b := newBrowser()
	auth := b.startLogin("op-a")
	fmt.Printf("RP が送った認可リクエスト: %s（state=%s）\n", endpoint(auth), auth.Query().Get("state"))
	callback := b.loginAtOP(*opA, auth.Query())
	fmt.Printf("OP-A からのコールバック: %s\n", shorten(callback))
	fmt.Printf("RP の結果: %s\n", b.finish(callback))

	fmt.Println()
	fmt.Println("== 2. mix-up 攻撃（OP-B で始めたのに、OP-A から応答が返る） ==")
	b = newBrowser()
	auth = b.startLogin("op-b")
	fmt.Printf("RP が送った認可リクエスト（OP-B 宛て）: %s（state=%s）\n", endpoint(auth), auth.Query().Get("state"))
	fmt.Println("攻撃者（OP-B）は、同じパラメータのまま、ユーザーを OP-A の /authorize に送る")
	callback = b.loginAtOP(*opA, auth.Query())
	fmt.Printf("OP-A からのコールバック: %s\n", shorten(callback))
	fmt.Printf("RP の結果: %s\n", b.finish(callback))
}

// browser は、Cookie を覚え、リダイレクトを 1 回ずつたどるブラウザの代わり。
type browser struct{ c *http.Client }

func newBrowser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

// startLogin は、RP の「ログイン」を押し、RP が返した OP の認可リクエストの URL を返す。
func (b *browser) startLogin(provider string) *url.URL {
	resp, err := b.c.Get(*rp + "/login?provider=" + provider)
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		log.Fatal(err)
	}
	return u
}

// loginAtOP は、認可リクエストのパラメータで OP にログインし、OP が返したコールバックの URL を返す。
// ログイン画面を開く代わりに、フォームの送信先 /login に直接送る（OP は /login でもすべて検証し直す）。
func (b *browser) loginAtOP(op string, params url.Values) string {
	form := url.Values{}
	for k, v := range params {
		form[k] = v
	}
	form.Set("username", *user)
	form.Set("password", *password)
	resp, err := b.c.PostForm(op+"/login", form)
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		log.Fatalf("OP がコールバックを返さない: %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

var errorParam = regexp.MustCompile(`[?&]error=([^&]*)`)

// finish は、コールバックを RP に届け、RP の結果（ログインできたか、エラーか）を返す。
func (b *browser) finish(callback string) string {
	resp, err := b.c.Get(callback)
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if m := errorParam.FindStringSubmatch(loc); m != nil {
		msg, _ := url.QueryUnescape(m[1])
		return "拒否された（" + msg + "）"
	}
	if loc == "/" {
		return "ログインできた"
	}
	return fmt.Sprintf("想定外の応答: %d %s", resp.StatusCode, loc)
}

// endpoint は、URL のクエリを除いた部分を返す。
func endpoint(u *url.URL) string {
	return u.Scheme + "://" + u.Host + u.Path
}

// shorten は、URL の code の値を短くして表示する。
func shorten(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	q := u.Query()
	if c := q.Get("code"); len(c) > 8 {
		q.Set("code", c[:8]+"...")
	}
	u.RawQuery = q.Encode()
	return strings.ReplaceAll(u.String(), "%2F", "/")
}
