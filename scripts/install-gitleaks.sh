#!/bin/sh
# Gets the gitleaks program ready: take the release package bundled in the plugin -> check SHA-256 -> unpack the program -> put it at the given location. No network.
# Usage: install-gitleaks.sh <package path> <package SHA-256> <where to put the program (full path)>
# Exits 0 on success. On failure exits non-zero with a one-line reason on stderr (nothing else). Putting it in place is the last step, done in a single rename, so a failure midway leaves no half-installed program.
set -u
src=$1
want=$2
dest=$3

fail() {
  printf '%s\n' "$2" >&2
  exit "$1"
}

dir=$(dirname "$dest")
mkdir -p "$dir" || fail 10 "建不了目录 $dir"
tmp="$dir/.install.$$"
rm -rf "$tmp"
mkdir -p "$tmp/x" || fail 10 "建不了临时目录 $tmp"
trap 'rm -rf "$tmp"' EXIT

pkg=$src
[ -f "$pkg" ] || fail 12 "找不到 gitleaks 的包：$pkg"

if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$pkg" | cut -c1-64)
elif command -v shasum >/dev/null 2>&1; then
  got=$(shasum -a 256 "$pkg" | cut -c1-64)
elif command -v openssl >/dev/null 2>&1; then
  got=$(openssl dgst -sha256 "$pkg" | sed 's/^.*= *//')
else
  fail 13 "这台机器没有 sha256sum / shasum / openssl，核对不了 gitleaks 的包"
fi
[ "$got" = "$want" ] || fail 14 "gitleaks 的包校验值对不上（包坏了或被换过），没装"

case "$src" in
*.zip)
  # The Windows package is a zip: Git ships unzip; if missing, use the system tar (understands zip since Windows 10)
  if command -v unzip >/dev/null 2>&1; then
    unzip -o -q "$pkg" -d "$tmp/x" || fail 15 "解不开 gitleaks 的包"
  elif [ -x /c/Windows/System32/tar.exe ]; then
    /c/Windows/System32/tar.exe -xf "$(cygpath -w "$pkg" 2>/dev/null || printf '%s' "$pkg")" -C "$(cygpath -w "$tmp/x" 2>/dev/null || printf '%s' "$tmp/x")" || fail 15 "解不开 gitleaks 的包"
  else
    fail 15 "这台机器没有 unzip，解不开 gitleaks 的包"
  fi
  ;;
*)
  tar -xzf "$pkg" -C "$tmp/x" || fail 15 "解不开 gitleaks 的包"
  ;;
esac

bin="$tmp/x/gitleaks"
[ -f "$bin.exe" ] && bin="$bin.exe"
[ -f "$bin" ] || fail 16 "gitleaks 的包里没有程序"
chmod +x "$bin" 2>/dev/null
"$bin" version >/dev/null 2>&1 || fail 17 "解出来的 gitleaks 在这台机器上跑不起来（平台不对？）"
mv -f "$bin" "$dest" || fail 18 "放不到 $dest"
exit 0
