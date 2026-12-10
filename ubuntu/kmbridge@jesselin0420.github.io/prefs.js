// KMBridge 鍵鼠共用：設定頁

import Adw from 'gi://Adw';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Gtk from 'gi://Gtk';

import {ExtensionPreferences} from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

const SIDES = ['right', 'left', 'top', 'bottom'];
const SIDE_LABELS = ['右邊', '左邊', '上面', '下面'];

function localIps() {
    try {
        const [ok, out] = GLib.spawn_command_line_sync('hostname -I');
        if (!ok)
            return [];
        return new TextDecoder().decode(out).trim().split(/\s+/)
            .filter(a => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a));
    } catch (e) {
        return [];
    }
}

export default class KMBridgePrefs extends ExtensionPreferences {
    fillPreferencesWindow(window) {
        const settings = this.getSettings();
        window.set_default_size(560, 640);

        const page = new Adw.PreferencesPage({title: '鍵鼠共用', icon_name: 'input-mouse-symbolic'});
        window.add(page);

        // ── 連線 ──
        const conn = new Adw.PreferencesGroup({
            title: '連線',
            description: 'Windows 那台的 KMBridge 要填「這台的 IP」、同一個連接埠和同一個密碼。',
        });
        page.add(conn);

        const ips = localIps();
        const ipRow = new Adw.ActionRow({
            title: '這台的 IP',
            subtitle: ips.length ? ips.join('、') : '找不到區網 IP（有連上網路嗎？）',
        });
        ipRow.subtitle_selectable = true;
        conn.add(ipRow);

        const enabled = new Adw.SwitchRow({title: '啟用鍵鼠共用'});
        settings.bind('enabled', enabled, 'active', Gio.SettingsBindFlags.DEFAULT);
        conn.add(enabled);

        const pw = new Adw.PasswordEntryRow({title: '密碼（兩台要一樣）'});
        pw.text = settings.get_string('password');
        pw.show_apply_button = true;
        pw.connect('apply', () => settings.set_string('password', pw.text));
        conn.add(pw);

        const port = new Adw.SpinRow({
            title: '連接埠',
            subtitle: '一般不用改；被占用時才換（兩台要一樣）',
            adjustment: new Gtk.Adjustment({lower: 1024, upper: 65535, step_increment: 1, page_increment: 10}),
        });
        settings.bind('port', port, 'value', Gio.SettingsBindFlags.DEFAULT);
        conn.add(port);

        // ── 螢幕位置 ──
        const layout = new Adw.PreferencesGroup({
            title: '螢幕位置',
            description: '滑鼠移到這一邊的螢幕邊緣，就會跑到 Windows；從 Windows 的反方向邊緣移回來。\n' +
                'Windows 那台也要設定「Ubuntu 在它的哪一邊」，通常是相反的方向。',
        });
        page.add(layout);

        const side = new Adw.ComboRow({
            title: 'Windows 的螢幕在這台的',
            model: Gtk.StringList.new(SIDE_LABELS),
        });
        side.selected = Math.max(SIDES.indexOf(settings.get_string('side')), 0);
        side.connect('notify::selected', () => settings.set_string('side', SIDES[side.selected]));
        layout.add(side);

        const speed = new Adw.SpinRow({
            title: '控制 Windows 時的滑鼠速度',
            subtitle: '1 ＝ 跟這台一樣；Windows 解析度比較高時可以調大',
            digits: 1,
            adjustment: new Gtk.Adjustment({lower: 0.3, upper: 4.0, step_increment: 0.1, page_increment: 0.5}),
        });
        settings.bind('speed', speed, 'value', Gio.SettingsBindFlags.DEFAULT);
        layout.add(speed);

        // ── 其他 ──
        const other = new Adw.PreferencesGroup({title: '其他'});
        page.add(other);
        const clip = new Adw.SwitchRow({title: '同步文字剪貼簿', subtitle: '一台複製，另一台直接貼上'});
        settings.bind('clipboard', clip, 'active', Gio.SettingsBindFlags.DEFAULT);
        other.add(clip);
        other.add(new Adw.ActionRow({
            title: '緊急收回控制權',
            subtitle: '控制 Windows 時按 Ctrl+Alt+Esc，鍵盤滑鼠馬上回到這台',
        }));
    }
}
