import Spec

/-!
# Lean のモデルを実行するオラクル

Go の PBT から使う。標準入力から 1 行ずつ問い合わせを読み、モデルの答えを 1 行で返す。
フィールドはタブ区切り。

- `verifier <s>` → `true` / `false`
- `redirect <uri> <登録済み URI 1> <登録済み URI 2> ...` → `true` / `false`
- `callback <state> <iss> <state 1> <issuer 1> <state 2> <issuer 2> ...` → 番号 / `none`
-/

open Spec

def pendings : List String → List Pending
  | s :: i :: rest => ⟨s, i⟩ :: pendings rest
  | _ => []

def answer : List String → String
  | ["verifier", s] => toString (validVerifier s)
  | "redirect" :: u :: registered => toString (redirectAllowed registered u)
  | "callback" :: state :: iss :: rest =>
    match resolveCallback (pendings rest) state iss with
    | some k => toString k
    | none => "none"
  | _ => "error"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let line := if line.endsWith "\n" then line.dropEnd 1 |>.toString else line
  stdout.putStrLn (answer (line.splitOn "\t"))
  stdout.flush
  loop stdin stdout

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
