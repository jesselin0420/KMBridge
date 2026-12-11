#!/bin/bash
# 檢查並打包 KMBridge 鍵鼠共用（GNOME 擴充功能）
#
# 用法：  ./build.sh
# 產生：  dist/kmbridge@jesselin0420.github.io.shell-extension.zip
#
# GNOME 擴充功能是 JavaScript，不需要編譯；這個腳本會：
#   1. 檢查設定檔（schema）格式
#   2. 檢查程式有沒有語法錯誤
#   3. 打包成 .zip。對方只需要這個 zip（不需要 build.sh / install.sh）：
#        gnome-extensions install --force <zip 檔>
#      登出再登入後執行
#        gnome-extensions enable kmbridge@jesselin0420.github.io
#      或在「擴充功能」程式裡打開它
set -euo pipefail
cd "$(dirname "$0")"

UUID="kmbridge@jesselin0420.github.io"
SRC="$UUID"
SCHEMA="schemas/org.gnome.shell.extensions.kmbridge.gschema.xml"
OUT="dist"

for cmd in glib-compile-schemas gnome-extensions; do
    if ! command -v "$cmd" >/dev/null; then
        echo "找不到 $cmd，請在有 GNOME 桌面的 Ubuntu 上執行。"
        exit 1
    fi
done

echo "1/3 檢查設定檔…"
glib-compile-schemas --strict --dry-run "$SRC/schemas"

echo "2/3 檢查程式語法…"
if command -v gjs >/dev/null; then
    tmp="$(mktemp -d)"
    trap 'rm -rf -- "${tmp:?}"' EXIT
    for f in extension.js net.js xfer.js prefs.js; do
        # 拿掉 import/export 只檢查語法（GNOME 的模組在桌面外面載入不了）
        sed -E 's/^import .*$//; s/^export default //' "$SRC/$f" > "$tmp/$f.mjs"
        result="$(gjs -m "$tmp/$f.mjs" 2>&1 || true)"
        if [[ "$result" == *SyntaxError* ]]; then
            echo "  ✗ $f 有語法錯誤："
            echo "$result" | grep "SyntaxError"
            exit 1
        fi
        echo "  ✓ $f"
    done
else
    echo "  （沒有 gjs，略過語法檢查）"
fi

echo "3/3 打包…"
mkdir -p "$OUT"
gnome-extensions pack "$SRC" --force --out-dir="$OUT" --schema="$SCHEMA" --extra-source=net.js --extra-source=xfer.js

echo
echo "完成：$OUT/$UUID.shell-extension.zip"
