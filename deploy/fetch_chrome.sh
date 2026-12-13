#!/usr/bin/env bash
# Chrome for Testing 引导下载：构建/运行前把发行包内引用的 Chrome
# 落到 tools/chrome-for-testing/（该目录不入 git——二进制超 GitHub 限制，
# 由本脚本按版本拉取官方 zip）。
#
# 下载源顺序：CHROME_URL（显式指定）-> npmmirror -> Google 官方源。
# Dockerfile 里的 CHROME_VERSION 默认值必须与这里保持一致。
set -euo pipefail

CHROME_VERSION="${CHROME_VERSION:-151.0.7922.34}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/tools/chrome-for-testing/$CHROME_VERSION"

if [ -x "$DEST/chrome-linux64/chrome" ]; then
  echo "chrome already present: $DEST/chrome-linux64/chrome"
  exit 0
fi

echo "downloading Chrome for Testing $CHROME_VERSION ..."
mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

CANDIDATES=(
  "${CHROME_URL:-}"
  "https://registry.npmmirror.com/-/binary/chrome-for-testing/$CHROME_VERSION/linux64/chrome-linux64.zip"
  "https://storage.googleapis.com/chrome-for-testing-public/$CHROME_VERSION/linux64/chrome-linux64.zip"
)

ok=0
for url in "${CANDIDATES[@]}"; do
  test -n "$url" || continue
  echo "trying: $url"
  if curl -fL --retry 2 --connect-timeout 20 -o "$TMP/chrome.zip" "$url"; then
    ok=1
    break
  fi
done
if test "$ok" != 1; then
  echo "Chrome 下载失败：请用 CHROME_URL 指定一个可达的 chrome-linux64.zip 地址后重试" >&2
  exit 1
fi

unzip -q "$TMP/chrome.zip" -d "$DEST"
chmod +x "$DEST/chrome-linux64/chrome"
echo "installed: $DEST/chrome-linux64/chrome"
