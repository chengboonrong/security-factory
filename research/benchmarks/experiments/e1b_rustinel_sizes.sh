#!/bin/sh
# E1b: download Rustinel v1.12.0 release assets, verify SHA-256, report binary sizes. Runs nothing.
# Usage: e1b_rustinel_sizes.sh <empty-scratch-dir>   (needs curl, shasum, unzip, llvm-strip on PATH)
set -eu
cd "$1"
v=1.12.0; base=https://github.com/Karib0u/rustinel/releases/download/v$v
for a in x86_64-unknown-linux-musl.tar.gz aarch64-apple-darwin.tar.gz x86_64-pc-windows-msvc.zip; do
  curl -fsSLO "$base/rustinel-$v-$a"
done
curl -fsSLO "$base/rustinel-$v-checksums-sha256.txt"
shasum -a 256 -c --ignore-missing "rustinel-$v-checksums-sha256.txt"
mkdir linux mac win
tar xzf "rustinel-$v-x86_64-unknown-linux-musl.tar.gz" -C linux
tar xzf "rustinel-$v-aarch64-apple-darwin.tar.gz" -C mac
unzip -q "rustinel-$v-x86_64-pc-windows-msvc.zip" -d win
for f in linux/*/rustinel mac/*/Rustinel.app/Contents/MacOS/rustinel win/*/rustinel.exe; do
  echo "E1b shipped $f bytes=$(wc -c < "$f" | tr -d ' ')"
done
for f in linux/*/rustinel mac/*/Rustinel.app/Contents/MacOS/rustinel; do
  llvm-strip -o stripped.bin "$f"
  echo "E1b stripped $f bytes=$(wc -c < stripped.bin | tr -d ' ')"
done
