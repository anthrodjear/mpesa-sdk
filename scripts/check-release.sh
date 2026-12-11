#!/usr/bin/env bash
# Read-only pre-tag guard for a release. Usage: ./scripts/check-release.sh X.Y.Z
#
# It never tags, pushes, publishes, commits or edits a file. It only reads git
# state, the repository's version literals and the public package registries.
set -euo pipefail

# ls-remote must never stop for an interactive credential prompt.
export GIT_TERMINAL_PROMPT=0

PROGRAM=${0##*/}

usage() {
  cat <<EOF
Usage: $PROGRAM X.Y.Z

Read-only guard to run on main immediately BEFORE pushing release tags.
Fails unless:
  1. the current branch is 'main' and the working tree is clean;
  2. HEAD equals the real tip of origin/main (never a stale commit);
  3. every authoritative version literal equals X.Y.Z;
  4. neither vX.Y.Z nor go/vX.Y.Z exists locally or remotely;
  5. PyPI and npm still report a version older than X.Y.Z
     (registry access errors only produce a warning).

This script changes nothing. See CONTRIBUTING.md "Releasing" for the full flow.
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi
if [ "$#" -ne 1 ]; then
  usage >&2
  printf 'ERROR: expected exactly one argument, got %d.\n' "$#" >&2
  exit 2
fi

version=$1
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  printf "ERROR: '$version' is not a strict X.Y.Z version.\n" >&2
  printf '       Fix: pass the bumped version, e.g. %s 0.10.2\n' "$PROGRAM" >&2
  exit 2
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(git -C "$script_dir" rev-parse --show-toplevel)
cd "$repo_root"

errors=()
error_code=0
add_error() {
  errors+=("$2")
  if [ "$error_code" -eq 0 ]; then error_code=$1; fi
}
warn() { printf 'WARN  %s\n' "$1" >&2; }
ok() { printf 'ok    %s\n' "$1"; }

# (a) branch and clean tree ---------------------------------------------------
branch=$(git symbolic-ref --quiet --short HEAD 2>/dev/null || true)
if [ "$branch" = "main" ]; then
  ok "on branch main"
else
  add_error 3 "on branch '${branch:-detached HEAD}', expected 'main'. Fix: check out main at the promoted release commit."
fi

dirty=$(git status --porcelain)
if [ -z "$dirty" ]; then
  ok "working tree is clean"
else
  add_error 3 "working tree is not clean. Fix: commit or stash changes, then re-run. Dirty paths:"
  printf '%s\n' "$dirty" | head -n 10 | sed 's/^/        /'
fi

# (b) HEAD must be the real origin/main tip -----------------------------------
head_sha=$(git rev-parse HEAD)
remote_main=$(git ls-remote --exit-code --refs origin refs/heads/main 2>/dev/null | awk 'NR == 1 { print $1 }' || true)
if [ -z "$remote_main" ]; then
  add_error 3 "could not read origin/main from the remote. Fix: check network/remote access, then re-run (a stale-commit tag has broken a release before)."
elif [ "$head_sha" != "$remote_main" ]; then
  add_error 3 "HEAD ${head_sha:0:12} is not origin/main ${remote_main:0:12}. Fix: pull the promoted main commit and re-run; do not tag from a stale commit."
else
  ok "HEAD ${head_sha:0:12} equals origin/main"
fi

# (c) every authoritative literal ---------------------------------------------
check_line() {
  local file=$1 expected=$2 label=$3
  if [ ! -f "$file" ]; then
    add_error 4 "$label: $file is missing. Fix: restore the file from main."
  elif ! grep -Fqx -- "$expected" "$file" 2>/dev/null; then
    add_error 4 "$label in $file is not $version. Expected the exact line: $expected"
  fi
}

# The 11 true version literals .bumpversion.toml maintains that still exist
# as literals: the 6 below, the 3 after them (current_version itself and the
# two security-event copies that previously drifted to 0.9.0 across three
# bumps), and both package-lock.json copies checked next. The two CHANGES.md
# entries in .bumpversion.toml are heading transforms ("# Unreleased" ->
# "# X.Y.Z (date)"), not literals, and are deliberately not checked here.
# The security-events test pin is also not checked: it is no longer a literal
# (the test derives SDK_VERSION from package.json at runtime, so it cannot
# drift from it). NOTE: .bumpversion.toml no longer carries an entry for
# that removed literal — the entry was removed (see the NOTE at the tail of
# .bumpversion.toml), so no stale search remains for bump-my-version to
# trip on.
check_line go/version.go "const Version = \"$version\"" "Go version"
check_line python/setup.py "setup(version=\"$version\")" "setup.py version"
check_line python/pyproject.toml "version = \"$version\"" "pyproject.toml version"
check_line python/mpesa/__init__.py "__version__ = \"$version\"" "Python package __version__"
check_line typescript/package.json "  \"version\": \"$version\"," "package.json version"
check_line typescript/src/index.ts "export const VERSION = \"$version\";" "TypeScript VERSION"
check_line .bumpversion.toml "current_version = \"$version\"" ".bumpversion.toml current_version"
check_line typescript/src/types.ts "const SECURITY_EVENT_SDK_VERSION = \"$version\";" "TypeScript security-event SDK version"
check_line python/mpesa/config.py "_SDK_VERSION = \"$version\"" "Python security-event _SDK_VERSION"

lock=typescript/package-lock.json
if [ -f "$lock" ]; then
  # Bind each check to its neighbours: the lockfile also holds unrelated
  # 0.10.x dependency versions and a "node": ">=0.10.0" engine floor.
  root_line=$(sed -n '/^  "lockfileVersion": 3,$/{x;p;d}; h' "$lock" 2>/dev/null || true)
  if [ "$root_line" != "  \"version\": \"$version\"," ]; then
    add_error 4 "root version in $lock is '${root_line:-<missing>}', expected '  \"version\": \"$version\",'"
  fi
  pkg_line=$(sed -n '/^      "name": "@mpesa-sdk\/core",$/{n;p;}' "$lock" 2>/dev/null || true)
  if [ "$pkg_line" != "      \"version\": \"$version\"," ]; then
    add_error 4 "packages[''] version in $lock is '${pkg_line:-<missing>}', expected '      \"version\": \"$version\",'"
  fi
  if [ "$root_line" = "  \"version\": \"$version\"," ] && [ "$pkg_line" = "      \"version\": \"$version\"," ]; then
    ok "all 11 authoritative literals equal $version"
  fi
else
  add_error 4 "$lock is missing. Fix: restore the file from main."
fi

# (d) neither tag may already exist -------------------------------------------
for tag in "v$version" "go/v$version"; do
  if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    add_error 5 "local tag '$tag' already exists. Fix: do not re-tag; pick the next version."
  fi
  remote_tag=$(git ls-remote --exit-code --refs origin "refs/tags/$tag" 2>/dev/null | awk 'NR == 1 { print $1 }' || true)
  if [ -n "$remote_tag" ]; then
    add_error 5 "remote tag '$tag' already exists at ${remote_tag:0:12}. Fix: pick the next version."
  fi
done
if ! git rev-parse -q --verify "refs/tags/v$version" >/dev/null && \
   ! git rev-parse -q --verify "refs/tags/go/v$version" >/dev/null; then
  ok "no local release tags for $version"
fi

# (e) registries must still be older ------------------------------------------
py=""
for candidate in python3 python; do
  # `command -v` alone is not enough: on Windows Git Bash, python3 can be a
  # non-functional Microsoft Store stub that exits 1 for every invocation.
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'pass' >/dev/null 2>&1; then
    py=$candidate
    break
  fi
done

newer() { # $1 published, $2 candidate -> true when candidate > published
  "$py" -c 'import sys
a = tuple(int(x) for x in sys.argv[1].split("."))
b = tuple(int(x) for x in sys.argv[2].split("."))
sys.exit(0 if b > a else 1)' "$1" "$2"
}

check_registry() {
  local name=$1 url=$2 expr=$3 raw published
  if [ -z "$py" ] || ! command -v curl >/dev/null 2>&1; then
    warn "$name check skipped (curl/python unavailable)."
    return 0
  fi
  raw=$(curl -fsS --max-time 15 "$url" 2>/dev/null) || raw=""
  if [ -z "$raw" ]; then
    warn "$name is unreachable; could not verify registry age (access errors are non-fatal)."
    return 0
  fi
  published=$(printf '%s' "$raw" | "$py" -c "import json,sys; print(json.load(sys.stdin)$expr)" 2>/dev/null) || published=""
  if [ -z "$published" ]; then
    warn "$name response could not be parsed; could not verify registry age."
    return 0
  fi
  if newer "$published" "$version"; then
    ok "$name reports $published (older than $version)"
  else
    add_error 6 "$name reports $published, which is not older than $version. Fix: stop — this version may already be published; pick the next one."
  fi
}

check_registry "PyPI" "https://pypi.org/pypi/mpesa-daraja-core/json" '.get("info",{}).get("version","")'
check_registry "npm" "https://registry.npmjs.org/@mpesa-sdk%2fcore" '.get("dist-tags",{}).get("latest","")'

# result ----------------------------------------------------------------------
if [ "${#errors[@]}" -gt 0 ]; then
  printf '\nFAIL: %d issue(s) must be fixed before tagging %s:\n' "${#errors[@]}" "$version" >&2
  for message in "${errors[@]}"; do
    printf '  - %s\n' "$message" >&2
  done
  printf '\nRe-run after fixing: %s %s\n' "$PROGRAM" "$version" >&2
  exit "$error_code"
fi

printf '\nREADY: tag v%s and go/v%s from this exact main commit.\n' "$version" "$version"
