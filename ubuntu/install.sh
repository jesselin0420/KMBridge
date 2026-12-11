#!/bin/bash
# 安裝 KMBridge 鍵鼠共用（GNOME 擴充功能）到目前的使用者
#
# 用法：  ./install.sh        （不要加 sudo）
set -euo pipefail
cd "$(dirname "$0")"

UUID="kmbridge@jesselin0420.github.io"
SRC="$UUID"
DEST="$HOME/.local/share/gnome-shell/extensions/$UUID"

if [[ $EUID -eq 0 ]]; then
    echo "請不要用 sudo 執行，直接打： ./install.sh"
    echo "（用 sudo 會裝到系統管理員帳號底下，你的帳號用不到）"
    exit 1
fi

# 先檢查程式（同 build.sh 的前兩步，但不打包）
glib-compile-schemas --strict --dry-run "$SRC/schemas"

echo "複製檔案到 $DEST"
mkdir -p "$DEST/schemas"
cp "$SRC/metadata.json" "$SRC/extension.js" "$SRC/net.js" "$SRC/xfer.js" "$SRC/prefs.js" "$DEST/"
cp "$SRC/schemas/"*.gschema.xml "$DEST/schemas/"
glib-compile-schemas "$DEST/schemas/"

# 加到「已啟用的擴充功能」清單
gsettings set org.gnome.shell disable-user-extensions false
current="$(gsettings get org.gnome.shell enabled-extensions)"
if [[ "$current" != *"$UUID"* ]]; then
    if [[ "$current" == "@as []" || "$current" == "[]" ]]; then
        new="['$UUID']"
    else
        new="${current%]}, '$UUID']"
    fi
    gsettings set org.gnome.shell enabled-extensions "$new"
fi

echo
echo "安裝完成！"
echo "請「登出再登入」一次（Ubuntu 要重新登入才會載入新的程式），"
echo "之後在頂端列按滑鼠圖示 →「設定…」設定密碼和 Windows 在哪一邊。"
if [[ -d "/usr/share/gnome-shell/extensions/$UUID" ]]; then
    echo
    echo "你有裝登入畫面版：請再執行一次 ./install-login-screen.sh，登入畫面才會用新的程式。"
fi
