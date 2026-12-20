# oidc-login-lean-pbt

OIDC のログインで使う **文字列の検証** を、**Lean の証明** と **Go のプロパティベーステスト（PBT）** の両方で確かめる例です。
複数の OP（IdP）のアカウントを 1 つのセッションにつなげる **マルチログイン** の RP と、学習用の最小の OP も入っています。

| 役割 | 何を確かめるか |
| --- | --- |
| Lean（`spec/`） | 検証の **仕様（モデル）** が、どんな文字列に対しても安全な性質を満たすことを証明する |
| Go の PBT（`validate/*_test.go`） | Go の **実装** が、ランダムに作った紛らわしい入力で、Lean のモデルと同じ判定をするかを確かめる |

解説記事（連載「Lean と PBT で確かめる OIDC ログイン」）:

1. [第1回 認証と認可、OIDC のログインの全体像](https://qiita.com/kokeshiM0chi/items/277c399a1b5b936cb0fb)
2. [第2回 redirect_uri の完全一致と、オープンリダイレクト](https://qiita.com/kokeshiM0chi/items/760999e1e4bc1d580fa9)
3. [第3回 PKCE で認可コードの横取りを防ぐ](https://qiita.com/kokeshiM0chi/items/a186550b805d3ee97a2f)
4. [第4回 マルチログインと mix-up 攻撃：state と iss](https://qiita.com/kokeshiM0chi/items/a72a36c14055d62977ca)

Lean の証明が保証するのはモデルについてだけで、Go の実装が正しいかは分かりません。
そこで、Lean のモデルを実行ファイル（オラクル）にして、Go の PBT から呼び出し、実装の判定と比べます。

## 検証している文字列

| 検証 | 仕様 | Lean の定理 | Go の関数 |
| --- | --- | --- | --- |
| redirect_uri（OP） | 登録済みの URI と完全一致するときだけ受け付ける。ループバック `http://127.0.0.1` だけはポート番号が違ってもよい（RFC 8252 7.3） | `redirect_exact_unless_loopback`: ループバック以外は完全一致しか受け付けない<br>`redirect_loopback_port_only`: 完全一致しないのに受け付けるのは、ポート番号だけが違うときに限る<br>`redirect_allows_registered`、`redirect_allows_loopback_port`: 登録済みの URI と、ループバックにポート番号を付けた URI は受け付ける | `validate.RedirectAllowed` |
| PKCE の code_verifier（OP） | 43〜128 文字で、英数字と `-._~` だけ（RFC 7636 4.1） | `validVerifier_iff`、`validVerifier_ascii`: 通る文字列はすべて ASCII | `validate.VerifierValid` |
| コールバックの state と iss（RP） | state が一致する進行中のログインを探し、iss がそのログインを始めた OP の issuer と一致するときだけ受け付ける（RFC 9207。マルチログインでの mix-up 攻撃の対策） | `resolveCallback_sound`、`resolveCallback_rejects_other_issuer`、`resolveCallback_rejects_missing_iss` | `validate.ResolveCallback` |

## 構成

```
spec/                Lean: モデル（Spec/*.lean）、定理、オラクル（Main.lean）、公理の監査（Audit.lean）
validate/            Go: 検証の実装と、Lean のオラクルと比べる PBT
cmd/op/              Go: 学習用の最小の OP（認可コードフロー + PKCE、ID トークンは RS256）
cmd/rp/              Go: マルチログインの RP（go-oidc で ID トークンを検証）
.github/workflows/   CI: Lean の証明 → 公理の監査 → Go のテスト（main の確認用）
```

## テストを動かす

必要なもの: Go 1.26 以上、Lean（[elan](https://github.com/leanprover/elan) でインストール。バージョンは `spec/lean-toolchain` で決まる）。

```console
$ make help    # コマンドの一覧
$ make check   # Lean の証明と公理の監査、Go の例示テストと PBT をまとめて実行する
$ make demo    # バグを入れた実装の違反を検出する（失敗するのが正しい）
```

| コマンド | 内容 |
| --- | --- |
| `make spec` | Lean: 定理を証明し、PBT のオラクルをビルドする |
| `make audit` | Lean: 定理が使っている公理を表示する（`sorryAx` があれば失敗） |
| `make test` | Go: 例示テストと、Lean のモデルと比べる PBT |
| `make demo` | Go: `net/url` に書き換えた redirect_uri の検証の違反を検出する |
| `make demo-pkce` | Go: `unicode` で書き換えた code_verifier の検証の違反を検出する |
| `make demo-callback` | Go: iss がなければ照合を飛ばすように書き換えたコールバックの照合の違反を検出する |
| `make measure` | URI の生成器を変える前と後で、`demo` のバグを見つけられた回数を数える |
| `make measure-pkce` | code_verifier の生成器を変える前と後で、`demo-pkce` のバグを見つけられた回数を数える |
| `make check` | `audit` と `test` をまとめて実行する |
| `make op-a` / `make op-b` / `make rp` | 学習用の OP と、マルチログインの RP を起動する |
| `make pkce-demo` | 横取りした認可コードを、code_verifier なしでは引き換えられないことを確かめる（先に `make op-a`） |
| `make mixup-demo` | mix-up 攻撃の応答を、RP が拒否することを確かめる（先に `make op-a`、`make op-b`、`make rp`） |

## ログインを試す

ターミナルを 3 つ開きます。

```console
$ make op-a
$ make op-b
$ make rp
```

http://localhost:8080 を開き、OP-A（alice / alice-pass）でログインしたあと、OP-B（bob / bob-pass）でもログインすると、
2 つのアカウントが 1 つのセッションにつながります。

```mermaid
sequenceDiagram
  participant B as ブラウザ
  participant RP as RP (:8080)
  participant OP as OP-A (:9001)
  B->>RP: /login?provider=op-a
  Note over RP: state, nonce, code_verifier を作り、<br/>「state と OP-A の issuer」を保存
  RP->>B: OP-A の /authorize へ（code_challenge = S256(code_verifier)）
  B->>OP: /authorize
  Note over OP: redirect_uri と code_challenge を検証
  OP->>B: ログイン画面
  B->>OP: ユーザー名とパスワード
  OP->>B: redirect_uri へ（code, state, iss）
  B->>RP: /callback?code&state&iss
  Note over RP: state と iss を照合（ResolveCallback）
  RP->>OP: /token（code, code_verifier）
  Note over OP: S256(code_verifier) = code_challenge を検証
  OP->>RP: ID トークン
  Note over RP: 署名・iss・aud・exp・nonce を検証し、アカウントをつなぐ
```

## 違反を検出するデモ

`validate/demo_test.go` に、`RedirectAllowed` のループバックの比較を `net/url` のパースに書き換えた実装（`redirectAllowedNetURL`）があります。
`make demo` を実行すると、PBT がこの実装と Lean のモデルを比べ、判定が食い違う入力を見つけて落ちます。

```console
$ make demo
PBT_DEMO=1 go test -run TestDemo ./validate/
--- FAIL: TestDemo_RedirectNetURL_MatchesLean (0.07s)
    validate_test.go:118: [rapid] failed after 2 tests: RedirectAllowed(["http://127.0.0.1/callback"], "http://127.0.0.1/callback?") = true, Lean のモデルは false
```

- Lean の証明はモデルについてなので、実装を書き換えても証明はそのまま通ります。
- `http://127.0.0.1/callback?` を、モデルは拒否しますが、`net/url` で比べるとパスが同じなので受け付けてしまいます。

## このリポジトリが保証しないこと

- 保証しているのは、上の表の検証だけです。アプリ全体が安全になるわけではありません（セッション管理、CSRF、鍵の管理などは対象外）。
- OP と RP は学習用です。データはメモリに置き、OP のユーザーは 1 人だけです。本番では使わないでください。
- 実在の OP には、コールバックに `iss` を付けないもの（RFC 9207 に未対応）もあります。その場合は、OP ごとに別の redirect_uri を使うなど、別の方法で mix-up を防ぎます。
