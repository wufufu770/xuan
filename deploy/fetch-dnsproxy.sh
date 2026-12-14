#!/usr/bin/env bash
# 下载 dnsproxy（栈内 DoH 解析器）二进制到 bin/，供 deploy/Dockerfile.dnsproxy 构建。
# bin/ 在 .gitignore 里，二进制和 nuclei 一样只在本地保留。
set -Eeuo pipefail

VERSION="${1:-v0.87.1}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${REPO_DIR}/tools/dnsproxy-linux-amd64"

if [ -x "${OUT}" ]; then
  echo "已存在：${OUT}"
  exit 0
fi

URL="https://github.com/AdguardTeam/dnsproxy/releases/download/${VERSION}/dnsproxy-linux-amd64-${VERSION}.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

echo "==> 下载 ${URL}"
curl -fL --retry 3 --connect-timeout 20 -o "${TMP}/dnsproxy.tar.gz" "${URL}"
tar xzf "${TMP}/dnsproxy.tar.gz" -C "${TMP}"
BIN="$(find "${TMP}" -type f -name dnsproxy | head -1)"
[ -n "${BIN}" ] || { echo "压缩包里没找到 dnsproxy 可执行文件" >&2; exit 1; }

mkdir -p "${REPO_DIR}/tools"
install -m 0755 "${BIN}" "${OUT}"
echo "==> 完成：${OUT}"
