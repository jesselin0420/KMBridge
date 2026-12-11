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
            description: '兩台中一台選「等對方連過來」，另一台選「連到對方」並填它的 IP；連接埠和密碼兩台要一樣。\n' +
                '另一台可以是 Windows 或 Ubuntu。',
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

        const how = new Adw.ComboRow({
            title: '連線方式',
            model: Gtk.StringList.new(['等對方連過來', '連到對方']),
        });
        const host = new Adw.EntryRow({title: '對方的 IP'});
        host.text = settings.get_string('peer-host');
        host.show_apply_button = true;
        how.selected = host.text.trim() ? 1 : 0;
        host.visible = how.selected === 1;
        host.connect('apply', () => settings.set_string('peer-host', host.text.trim()));
        how.connect('notify::selected', () => {
            host.visible = how.selected === 1;
            settings.set_string('peer-host', how.selected === 1 ? host.text.trim() : '');
        });
        conn.add(how);
        conn.add(host);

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
            description: '滑鼠移到這一邊的螢幕邊緣，就會跑到另一台；從另一台的反方向邊緣移回來。\n' +
                '另一台也要設定「這台在它的哪一邊」，通常是相反的方向。接上或拔掉延伸螢幕時，控制權會自動回到原本那台。',
        });
        page.add(layout);

        const side = new Adw.ComboRow({
            title: '另一台的螢幕在這台的',
            model: Gtk.StringList.new(SIDE_LABELS),
        });
        side.selected = Math.max(SIDES.indexOf(settings.get_string('side')), 0);
        side.connect('notify::selected', () => settings.set_string('side', SIDES[side.selected]));
        layout.add(side);

        const speed = new Adw.SpinRow({
            title: '控制另一台時的滑鼠速度',
            subtitle: '1 ＝ 跟這台一樣；另一台解析度比較高時可以調大',
            digits: 1,
            adjustment: new Gtk.Adjustment({lower: 0.3, upper: 4.0, step_increment: 0.1, page_increment: 0.5}),
        });
        settings.bind('speed', speed, 'value', Gio.SettingsBindFlags.DEFAULT);
        layout.add(speed);

        // ── 其他 ──
        const other = new Adw.PreferencesGroup({title: '其他'});
        page.add(other);
        const clip = new Adw.SwitchRow({title: '同步剪貼簿', subtitle: '文字、圖片、檔案：一台複製，另一台直接貼上'});
        settings.bind('clipboard', clip, 'active', Gio.SettingsBindFlags.DEFAULT);
        other.add(clip);
        other.add(new Adw.ActionRow({
            title: '緊急收回控制權',
            subtitle: '控制另一台時按 Ctrl+Alt+Esc，鍵盤滑鼠馬上回到這台',
        }));
    }
}
