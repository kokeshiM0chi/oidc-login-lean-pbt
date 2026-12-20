package validate

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// Lean のモデルを実行するオラクル（spec/Main.lean）を、テストの間ずっと 1 つ動かしておく。
// 先に `cd spec && lake build` でビルドしておく。

var oracle struct {
	mu  sync.Mutex
	in  io.WriteCloser
	out *bufio.Reader
}

func TestMain(m *testing.M) {
	path := os.Getenv("LEAN_ORACLE")
	if path == "" {
		path = "../spec/.lake/build/bin/oracle"
	}
	cmd := exec.Command(path)
	in, err := cmd.StdinPipe()
	if err != nil {
		panic(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		panic(err)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Lean のオラクル %s を起動できません（cd spec && lake build でビルドしてください）: %v\n", path, err)
		os.Exit(1)
	}
	oracle.in, oracle.out = in, bufio.NewReader(out)
	code := m.Run()
	in.Close()
	cmd.Wait()
	os.Exit(code)
}

// failer は、*testing.T と *rapid.T の両方が満たすメソッド。
type failer interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
}

// ask は、Lean のモデルに問い合わせて、答えの 1 行を返す。
func ask(t failer, fields ...string) string {
	t.Helper()
	for _, f := range fields {
		if strings.ContainsAny(f, "\t\n") {
			t.Fatalf("タブと改行はオラクルに渡せない: %q", f)
		}
	}
	oracle.mu.Lock()
	defer oracle.mu.Unlock()
	if _, err := io.WriteString(oracle.in, strings.Join(fields, "\t")+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := oracle.out.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(line, "\n")
}
