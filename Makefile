# よく使うコマンド。make help で一覧を表示する。

.PHONY: help spec audit test demo measure check op-a op-b rp

help: ## コマンドの一覧
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  make %-8s %s\n", $$1, $$2}'

spec: ## Lean: 定理を証明し、PBT のオラクルをビルドする
	cd spec && lake build

audit: spec ## Lean: 定理が使っている公理を表示する（sorryAx があれば失敗）
	cd spec && lake env lean Audit.lean | tee /dev/stderr | (! grep -q sorryAx)

test: spec ## Go: 例示テストと、Lean のモデルと比べる PBT
	go vet ./...
	go test -v ./...

demo: spec ## Go: バグを入れた実装を Lean のモデルと比べ、違反を検出する（失敗するのが正しい）
	-PBT_DEMO=1 go test -run TestDemo ./validate/
	@rm -rf validate/testdata

measure: spec ## Go: URI の生成器を変える前と後で、demo のバグを見つけられた回数を数える（シード 1〜50）
	@for g in Old New; do n=0; for s in $$(seq 1 50); do \
	  rm -rf validate/testdata; \
	  MEASURE=1 go test -run "TestMeasure$$g$$" ./validate/ -rapid.seed=$$s >/dev/null 2>&1 || n=$$((n+1)); \
	done; echo "$$g: 50 回中 $$n 回で検出"; done; rm -rf validate/testdata

check: audit test ## audit と test をまとめて実行する

op-a: ## 学習用の OP-A を :9001 で起動する（alice / alice-pass）
	go run ./cmd/op -addr :9001 -issuer http://localhost:9001 -name OP-A

op-b: ## 学習用の OP-B を :9002 で起動する（bob / bob-pass）
	go run ./cmd/op -addr :9002 -issuer http://localhost:9002 -name OP-B -user bob -password bob-pass

rp: ## マルチログインの RP を :8080 で起動する（先に op-a と op-b を起動しておく）
	go run ./cmd/rp -providers op-a=http://localhost:9001,op-b=http://localhost:9002
