#!/usr/bin/env bash
set -euo pipefail

manifest="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/Cargo.toml"
scratch_dir=$(mktemp -d)
trap 'rm -rf -- "$scratch_dir"' EXIT

run() (
  cd -- "$scratch_dir" || exit
  cargo run --quiet --manifest-path "$manifest" -- --database-path todo.db "$@"
)

expect_line() {
  if ! grep -Fx -- "$1" <<<"$2"; then
    printf 'Expected line: %s\nActual output:\n%s\n' "$1" "$2" >&2
    return 1
  fi
}

echo "=== Eidetica Todo App Smoke Test ==="
run show-user
run set-user --name "Test User"
run set-user --email "test@example.com" --bio "A test user for the todo app"
run set-user --name "Alice Smith"
run show-user

run set-pref theme dark
prefs=$(run show-prefs)
expect_line 'theme: dark' "$prefs"
run set-pref theme light

title='Buy groceries'
added=$(run add "$title")
task_id=$(sed -n 's/^Added todo with ID: //p' <<<"$added")
if [[ ! $task_id =~ ^[^[:space:]()]+$ ]]; then
  printf 'Expected one new task ID, got:\n%s\n' "$added" >&2
  exit 1
fi
run add "Write documentation"
tasks=$(run list)
expect_line "[ ] $title (ID: $task_id)" "$tasks"
run complete "$task_id"

# Each command starts a new process and reopens the same SQLite file.
echo "=== SQLite Readback ==="
tasks=$(run list)
expect_line "[✓] $title (ID: $task_id)" "$tasks"
prefs=$(run show-prefs)
expect_line 'theme: light' "$prefs"
echo "=== Smoke test passed ==="
