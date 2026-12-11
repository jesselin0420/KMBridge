#!/bin/bash
# 讓 KMBridge 在「開機後的登入畫面」也能用：另一台的鍵鼠可以過來選使用者、打密碼
#
# 用法：  ./install-login-screen.sh            安裝或更新（不要加 sudo，需要時會問你的密碼）
#         ./install-login-screen.sh --remove   移除
#
# 要先用 ./install.sh 裝好、設定好密碼。之後改了 KMBridge 的設定（密碼、IP、在哪一邊）
# 或更新了程式，要再跑一次這個，登入畫面才會跟著換。
#
# 會做的事（都要 sudo）：
#   1. 把擴充功能複製一份到 /usr/share/gnome-shell/extensions/（登入畫面是 gdm 帳號在跑，看不到你家目錄）
#   2. 把你現在的設定存到 /etc/kmbridge/login-screen.json（只有 root 和 gdm 讀得到，裡面有連線密碼）
#      登入畫面不同步剪貼簿
#   3. 在 GDM 的設定裡啟用這個擴充功能，下次出現登入畫面（登出或重開機）就會生效
set -euo pipefail
cd "$(dirname "$0")"

UUID="kmbridge@jesselin0420.github.io"
SRC="$UUID"
SCHEMA_ID="org.gnome.shell.extensions.kmbridge"
USER_EXT="$HOME/.local/share/gnome-shell/extensions/$UUID"
SYS_EXT="/usr/share/gnome-shell/extensions/$UUID"
CONF_DIR="/etc/kmbridge"
CONF="$CONF_DIR/login-screen.json"
GDM_DCONF="/usr/share/gdm/dconf/95-kmbridge"
GEN="/usr/share/gdm/generate-config"

if [[ $EUID -eq 0 ]]; then
    echo "請不要用 sudo 執行，直接打： ./install-login-screen.sh"
    echo "（要讀你帳號裡的 KMBridge 設定；需要 sudo 的地方會自己問密碼）"
    exit 1
fi
if [[ ! -x "$GEN" ]] || ! getent group gdm >/dev/null; then
    echo "這台不是用 GDM 登入畫面（Ubuntu 預設的那個），沒辦法裝。"
    exit 1
fi

if [[ "${1:-}" == "--remove" ]]; then
    sudo rm -rf -- "$SYS_EXT" "$CONF_DIR" "$GDM_DCONF"
    sudo "$GEN"
    echo "已移除。下次出現登入畫面時就不會再啟動 KMBridge。"
    exit 0
fi

if [[ ! -d "$USER_EXT/schemas" ]]; then
    echo "請先執行 ./install.sh 安裝，並在「設定…」設好密碼。"
    exit 1
fi

# 讀你帳號裡的設定
tmp="$(mktemp)"
trap 'rm -f -- "$tmp"' EXIT
KMB_SCHEMAS="$USER_EXT/schemas" KMB_SCHEMA_ID="$SCHEMA_ID" gjs -c '
const {GLib, Gio} = imports.gi;
const src = Gio.SettingsSchemaSource.new_from_directory(
    GLib.getenv("KMB_SCHEMAS"), Gio.SettingsSchemaSource.get_default(), false);
const s = new Gio.Settings({settings_schema: src.lookup(GLib.getenv("KMB_SCHEMA_ID"), true)});
print(JSON.stringify({
    enabled: s.get_boolean("enabled"),
    password: s.get_string("password"),
    "peer-host": s.get_string("peer-host"),
    port: s.get_int("port"),
    side: s.get_string("side"),
    speed: s.get_double("speed"),
}));
' > "$tmp"
if ! grep -q '"password":"[^"]' "$tmp"; then
    echo "還沒設定連線密碼：請先在頂端列滑鼠圖示 →「設定…」設好密碼。"
    exit 1
fi

glib-compile-schemas --strict --dry-run "$SRC/schemas"

echo "需要系統管理員權限（sudo）："
# 1. 擴充功能
sudo rm -rf -- "$SYS_EXT"
sudo install -d -m 0755 "$SYS_EXT/schemas"
sudo install -m 0644 "$SRC/metadata.json" "$SRC/extension.js" "$SRC/net.js" "$SRC/xfer.js" "$SRC/prefs.js" "$SYS_EXT/"
sudo install -m 0644 "$SRC/schemas/"*.gschema.xml "$SYS_EXT/schemas/"
sudo glib-compile-schemas "$SYS_EXT/schemas/"

# 2. 設定（有密碼，只給 root 和 gdm 看）
sudo install -d -m 0755 "$CONF_DIR"
sudo install -m 0640 -o root -g gdm "$tmp" "$CONF"

# 3. 在登入畫面啟用
printf "[org/gnome/shell]\nenabled-extensions=['%s']\n" "$UUID" > "$tmp"
sudo install -m 0644 "$tmp" "$GDM_DCONF"
sudo "$GEN"

echo
echo "完成！下次出現登入畫面（登出或重新開機）就能用另一台的鍵鼠。"
echo "以後改了 KMBridge 的設定或更新程式，要再跑一次 ./install-login-screen.sh。"
echo "移除： ./install-login-screen.sh --remove"
