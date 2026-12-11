#!/bin/bash
# 移除 KMBridge 鍵鼠共用
UUID="kmbridge@jesselin0420.github.io"
gnome-extensions disable "$UUID" 2>/dev/null || true
rm -rf "$HOME/.local/share/gnome-shell/extensions/$UUID"
echo "已移除。登出再登入後就完全消失。"
if [[ -d "/usr/share/gnome-shell/extensions/$UUID" ]]; then
    echo "登入畫面那份還在，要一起移除請執行： ./install-login-screen.sh --remove"
fi
