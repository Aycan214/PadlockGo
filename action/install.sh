#!/usr/bin/env bash
# Puts the PadlockGo release binary for this runner on the PATH, after checking
# it against the release's checksums.txt.
set -euo pipefail

dir="$RUNNER_TEMP/padlockgo-bin"
mkdir -p "$dir"
exe=padlockgo
[ "${RUNNER_OS:-}" = Windows ] && exe=padlockgo.exe

if [ -n "${INPUT_BINARY:-}" ]; then
  cp "$INPUT_BINARY" "$dir/$exe"
else
  version="${INPUT_VERSION:-}"
  if [ -z "$version" ] && [[ "${ACTION_REF:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    version="$ACTION_REF"
  fi
  if [ -z "$version" ] || [ "$version" = latest ]; then
    version=$(gh release view --repo Aycan214/padlockgo --json tagName --jq .tagName)
  fi
  case "${RUNNER_OS:-Linux}" in
    Linux) os=linux ;;
    macOS) os=darwin ;;
    Windows) os=windows ;;
    *) echo "::error::PadlockGo has no build for $RUNNER_OS"; exit 1 ;;
  esac
  case "${RUNNER_ARCH:-X64}" in
    X64) arch=amd64 ;;
    ARM64) arch=arm64 ;;
    *) echo "::error::PadlockGo has no build for $RUNNER_ARCH"; exit 1 ;;
  esac
  ext=tar.gz
  [ "$os" = windows ] && ext=zip
  file="padlockgo_${version#v}_${os}_${arch}.$ext"
  base="https://github.com/Aycan214/padlockgo/releases/download/$version"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/$file" "$base/$file"
  curl -fsSL --retry 3 -o "$tmp/checksums.txt" "$base/checksums.txt"
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/checksums.txt")
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$file" | cut -d' ' -f1)
  else
    got=$(shasum -a 256 "$tmp/$file" | cut -d' ' -f1)
  fi
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    echo "::error::checksum mismatch for $file"
    exit 1
  fi
  mkdir -p "$tmp/x"
  if [ "$ext" = zip ]; then
    if command -v unzip >/dev/null 2>&1; then
      unzip -q -o "$tmp/$file" -d "$tmp/x"
    else
      powershell -NoProfile -Command "Expand-Archive -Force '$tmp/$file' '$tmp/x'"
    fi
  else
    tar -xzf "$tmp/$file" -C "$tmp/x"
  fi
  cp "$tmp/x/$exe" "$dir/$exe"
fi
chmod +x "$dir/$exe"
echo "$dir" >> "$GITHUB_PATH"
"$dir/$exe" --version
