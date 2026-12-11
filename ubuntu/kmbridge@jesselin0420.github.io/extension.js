// KMBridge 鍵鼠共用（Ubuntu / GNOME 端）
//
// 兩台電腦（這台 Ubuntu 和另一台 Windows 或 Linux）在同一個區網裡共用鍵盤滑鼠：
//   - 哪一台的滑鼠移到「對方那一邊」的螢幕邊緣，就變成控制另一台；移回來就還回去
//   - 剪貼簿自動同步：文字、圖片、檔案
//   - Ctrl+Alt+Esc：控制對方時，緊急收回控制權
//
// 連線：一台「等對方連過來」（設定裡「另一台的 IP」空白），另一台填它的 IP 連過去；
// 連接埠預設 24860，只接受區網位址，連線內容用密碼加密。
// Wayland 不讓一般程式抓鍵鼠或模擬輸入，所以整個做在 GNOME Shell 擴充功能裡：
//   - 控制對方：Main.pushModal 把所有鍵鼠事件抓過來、游標藏起來，轉送給另一台
//   - 被控制：Clutter 虛擬輸入裝置（跟 GNOME 遠端桌面同一套）
//
// 鎖定畫面和開機登入畫面也會執行（metadata 的 session-modes），讓另一台的鍵鼠能過來打密碼：
//   - 只能「被控制」，不能從這台控制對方；剪貼簿不同步；不顯示頂端列圖示和通知
//   - 登入畫面是 gdm 帳號在跑，讀不到你的設定，改讀 LOGIN_CONF（由 install-login-screen.sh 產生）

import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import GObject from 'gi://GObject';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

import {Link, isPrivateAddress, bbox, atEdge, entryPoint, step, exitPoint} from './net.js';
import {Outgoing, Incoming, listFiles, cleanRecv, recvRoot, MAX_IMAGE, MAX_FILES} from './xfer.js';

const LOGIN_CONF = GLib.getenv('KMBRIDGE_LOGIN_CONF') || '/etc/kmbridge/login-screen.json';   // 環境變數只給測試用
const EDGE_POLL_MS = 15;
const COOLDOWN_US = 400 * 1000;
const RETRY_SECONDS = 2;           // 主動連線失敗後幾秒再試
const RETRY_BAD_PASSWORD = 10;
const MAX_CLIP = 1024 * 1024;
const CB = St.ClipboardType.CLIPBOARD;
const FILES_MIME = 'x-special/gnome-copied-files';   // 檔案管理員複製檔案時用的格式
const NOTIFY_AFTER_US = 1500 * 1000;                 // 傳超過這麼久才跳「收到檔案」通知
const X_DEDUP_US = 3 * 1000 * 1000;                  // 同一份圖片／檔案幾秒內不重送（防止來回一直送）

const textDecoder = new TextDecoder('utf-8');
const textEncoder = new TextEncoder();

// 圖片的簡單指紋：自己放進剪貼簿的圖片，剪貼簿變了的通知回來時不要再送回去
function imageSig(arr) {
    let h = 2166136261;
    const stepN = Math.max(1, Math.floor(arr.length / 4096));
    for (let i = 0; i < arr.length; i += stepN)
        h = Math.imul(h ^ arr[i], 16777619);
    return `i:${arr.length}:${h >>> 0}`;
}

// 傳輸用的按鍵編號（1 左 2 右 3 中 4 上一頁 5 下一頁）↔ Clutter（1 左 2 中 3 右 8 上一頁 9 下一頁）
// 虛擬裝置的 notify_button 也是用 Clutter 編號（實測：給 evdev 的 0x110 會被丟掉）
const WIRE_FROM_CLUTTER = {1: 1, 3: 2, 2: 3, 8: 4, 9: 5};
const CLUTTER_FROM_WIRE = {1: 1, 2: 3, 3: 2, 4: 8, 5: 9};
const KEY_ESC = 1;
const KEY_CTRL = [29, 97];
const KEY_ALT = [56, 100];
const BUTTON_MASK = Clutter.ModifierType.BUTTON1_MASK | Clutter.ModifierType.BUTTON2_MASK |
    Clutter.ModifierType.BUTTON3_MASK;

const SIDE_NAMES = {right: '右邊', left: '左邊', top: '上面', bottom: '下面'};
const STATE_COLORS = {off: '#9a9996', error: '#f66151', waiting: '#9a9996', connected: '#57e389', active: '#62a0ea'};
const STATE_LABELS = {off: '⚪', error: '🔴', waiting: '⚪', connected: '🟢', active: '🔵'};

// 記錄（看得到：journalctl -b /usr/bin/gnome-shell | grep KMBridge）
function log(msg) {
    console.log(`KMBridge: ${msg}`);
}

// 鎖定畫面或登入畫面
function restricted() {
    return Main.sessionMode.isLocked || Main.sessionMode.isGreeter;
}

function sameMons(a, b) {
    return a.length === b.length && a.every((m, i) => m.every((v, j) => v === b[i][j]));
}

function validMons(mons) {
    if (!Array.isArray(mons))
        return [];
    return mons.filter(m => Array.isArray(m) && m.length === 4 &&
        m.every(v => Number.isFinite(v)) && m[2] > 0 && m[3] > 0);
}

class Bridge {
    constructor(settings, onStatus) {
        this._settings = settings;
        this._onStatus = onStatus;
        this._service = null;
        this._pending = new Set();
        this._link = null;
        this._peerName = '';
        this._remoteMons = [];
        this._mode = 'local';          // local | controlling | controlled
        this._grab = null;
        this._note = '';
        this._cooldownUntil = 0;
        this._lastClip = null;
        this._lastXSig = null;         // 最後送出或收到的圖片／檔案（避免來回一直送，只在 X_DEDUP_US 內有效）
        this._lastXTime = 0;
        this._xOut = null;             // 正在送的圖片／檔案
        this._xIn = null;              // 正在收的圖片／檔案
        this._heldKeys = new Set();    // 被控制時，對方按著的鍵（放開時要補）
        this._heldButtons = new Set();
        this._wheelAcc = {x: 0, y: 0};
    }

    start() {
        this._seat = Clutter.get_default_backend().get_default_seat();
        this._vPointer = this._seat.create_virtual_device(Clutter.InputDeviceType.POINTER_DEVICE);
        this._vKeyboard = this._seat.create_virtual_device(Clutter.InputDeviceType.KEYBOARD_DEVICE);
        this._cursor = Meta.CursorTracker.get_for_display(global.display);

        // 控制對方時把鍵鼠事件抓到這個看不見的小方塊上
        this._grabActor = new Clutter.Actor({reactive: true, width: 1, height: 1, opacity: 0});
        Main.uiGroup.add_child(this._grabActor);
        this._grabActor.connect('captured-event', (actor, event) => this._onGrabEvent(event));

        this._settingsId = this._settings.connect('changed', (s, key) => {
            if (['enabled', 'password', 'port', 'peer-host'].includes(key))
                this._restart();
            else
                this._emitStatus();
        });
        this._lastMons = this._localMons();
        this._monitorsId = Main.layoutManager.connect('monitors-changed', () => {
            // 這個通知在螢幕排列沒變時也會來（例如螢幕省電喚醒），真的變了才處理
            const mons = this._localMons();
            if (sameMons(mons, this._lastMons))
                return;
            this._lastMons = mons;
            log(`local monitors ${JSON.stringify(mons)}`);
            // 控制中螢幕排列變了（接上／拔掉延伸螢幕）：先把控制權還回來，免得位置全亂
            this._leaveRemote(true, undefined, 'local-monitors-changed');
            this._link?.send({t: 'screen', mons});
        });
        this._selection = global.display.get_selection();
        this._selectionId = this._selection.connect('owner-changed', (sel, type) => {
            if (type === Meta.SelectionType.SELECTION_CLIPBOARD)
                this._readClipboard(true);
        });
        this._sessionId = Main.sessionMode.connect('updated', () => {
            if (!restricted())
                return;
            // 鎖定了：正在控制對方就收回來，傳到一半的剪貼簿檔案停掉
            this._leaveRemote(true, undefined, 'locked');
            this._stopXfer();
            this._emitStatus();
        });
        this._pollId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, EDGE_POLL_MS, () => {
            this._pollEdge();
            return GLib.SOURCE_CONTINUE;
        });
        this._startNet();
    }

    stop() {
        this._onStatus = () => {};     // 關閉時不要跳「連線中斷」通知
        this._leaveRemote(true, undefined, 'extension-stop');
        this._endControlled();
        GLib.source_remove(this._pollId);
        this._settings.disconnect(this._settingsId);
        Main.layoutManager.disconnect(this._monitorsId);
        Main.sessionMode.disconnect(this._sessionId);
        this._selection.disconnect(this._selectionId);
        this._stopXfer();
        this._stopNet();
        this._grabActor.destroy();
        this._grabActor = null;
        this._vPointer = null;
        this._vKeyboard = null;
    }

    get status() {
        const port = this._settings.get_int('port');
        let s;
        if (!this._settings.get_boolean('enabled'))
            s = '已關閉';
        else if (!this._settings.get_string('password'))
            s = '請先到「設定…」設定密碼（兩台要一樣）';
        else if (this._note === 'port-busy')
            return `連接埠 ${port} 被別的程式占用，請到設定換一個`;
        else if (!this._link && this._host() && this._note === 'not-private')
            s = `${this._host()} 不是區網 IP（例如 192.168.x.x）`;
        else if (!this._link && this._host() && this._note === 'connect-failed')
            s = `連不上 ${this._host()}（另一台有開鍵鼠共用嗎？IP 對嗎？），重試中…`;
        else if (!this._link && this._host())
            s = `正在連線 ${this._host()}…`;
        else if (!this._link)
            s = `等待另一台連線（連接埠 ${port}）…`;
        else if (this._mode === 'controlling')
            s = `正在控制 ${this._peerName}（Ctrl+Alt+Esc 收回）`;
        else if (this._mode === 'controlled')
            s = `${this._peerName} 正在控制這台`;
        else
            s = `已連線 ${this._peerName}，在${SIDE_NAMES[this._side()]}`;
        if (this._note === 'bad-password' && !this._link)
            s += this._host() ? '\n（密碼跟另一台不一樣）' : '\n（剛才有人連線，但密碼不一樣）';
        return s;
    }

    get connected() {
        return !!this._link;
    }

    get peerName() {
        return this._peerName;
    }

    // off 已關閉 | error 要處理 | waiting 等待連線 | connected 已連線 | active 正在控制／被控制
    get state() {
        if (!this._settings.get_boolean('enabled'))
            return 'off';
        if (!this._settings.get_string('password') || this._note === 'port-busy' || this._note === 'not-private')
            return 'error';
        if (this._link)
            return this._mode === 'local' ? 'connected' : 'active';
        return this._note === 'bad-password' ? 'error' : 'waiting';
    }

    _emitStatus() {
        this._onStatus(this);
    }

    _side() {
        const s = this._settings.get_string('side');
        return SIDE_NAMES[s] ? s : 'right';
    }

    // 另一台的 IP：空白＝等對方連過來
    _host() {
        return this._settings.get_string('peer-host').trim();
    }

    _localMons() {
        return Main.layoutManager.monitors.map(m => [m.x, m.y, m.width, m.height]);
    }

    // ───────────────────────── 連線 ─────────────────────────

    _startNet() {
        this._note = '';
        if (!this._settings.get_boolean('enabled') || !this._settings.get_string('password')) {
            this._emitStatus();
            return;
        }
        if (this._host())
            this._dial();
        else
            this._listen();
    }

    // 主動連到另一台；斷線或失敗就過一下再連
    _dial() {
        this._retryId = 0;
        this._dialCancel = new Gio.Cancellable();
        const cancel = this._dialCancel;
        const client = new Gio.SocketClient({timeout: 4});
        client.connect_to_host_async(this._host(), this._settings.get_int('port'), cancel, (c, res) => {
            let conn;
            try {
                conn = c.connect_to_host_finish(res);
            } catch (e) {
                if (cancel.is_cancelled())
                    return;
                this._note = 'connect-failed';
                this._scheduleDial(RETRY_SECONDS);
                this._emitStatus();
                return;
            }
            if (cancel.is_cancelled()) {
                conn.close(null);
                return;
            }
            let addr = '';
            try {
                addr = conn.get_remote_address().get_address().to_string();
            } catch (e) {}
            if (!isPrivateAddress(addr)) {
                conn.close(null);
                this._note = 'not-private';
                this._emitStatus();
                return;
            }
            this._pending.add(this._makeLink(conn, false));
        });
        this._emitStatus();
    }

    _scheduleDial(seconds) {
        if (this._retryId || !this._host() || !this._dialCancel || this._dialCancel.is_cancelled())
            return;
        this._retryId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, seconds, () => {
            this._retryId = 0;
            this._dial();
            return GLib.SOURCE_REMOVE;
        });
    }

    _listen() {
        this._service = new Gio.SocketService();
        try {
            this._service.add_inet_port(this._settings.get_int('port'), null);
        } catch (e) {
            // 被占用：可能是剛登入時登入畫面那份還沒關掉，過一下再試
            this._service = null;
            this._note = 'port-busy';
            this._emitStatus();
            this._listenRetryId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, RETRY_SECONDS, () => {
                this._listenRetryId = 0;
                this._listen();
                return GLib.SOURCE_REMOVE;
            });
            return;
        }
        this._note = '';
        this._service.connect('incoming', (svc, conn) => {
            this._onIncoming(conn);
            return true;
        });
        this._service.start();
        this._emitStatus();
    }

    _stopNet() {
        this._dialCancel?.cancel();
        this._dialCancel = null;
        if (this._retryId) {
            GLib.source_remove(this._retryId);
            this._retryId = 0;
        }
        if (this._listenRetryId) {
            GLib.source_remove(this._listenRetryId);
            this._listenRetryId = 0;
        }
        if (this._service) {
            this._service.stop();
            this._service.close();
            this._service = null;
        }
        for (const l of [...this._pending])
            l.close('stopped');
        this._link?.close('stopped');
    }

    _restart() {
        this._leaveRemote(true, undefined, 'settings-changed');
        this._stopNet();
        this._startNet();
    }

    _onIncoming(conn) {
        let addr = '';
        try {
            addr = conn.get_remote_address().get_address().to_string();
        } catch (e) {}
        if (!isPrivateAddress(addr)) {
            console.log(`KMBridge: 拒絕非區網連線 ${addr}`);
            conn.close(null);
            return;
        }
        if (this._pending.size > 4) {
            conn.close(null);
            return;
        }
        this._pending.add(this._makeLink(conn, true));
    }

    _makeLink(conn, isServer) {
        return new Link(conn, isServer, this._settings.get_string('password'), {
            getHello: () => ({
                t: 'hello', magic: 'kmbridge', os: 'linux',
                name: GLib.get_host_name(), mons: this._localMons(),
            }),
            onReady: (l, hello) => this._onReady(l, hello),
            onMessage: (l, msg) => {
                if (l === this._link)
                    this._onMessage(msg);
            },
            onClose: (l, reason) => this._onClose(l, reason),
        });
    }

    _onReady(link, hello) {
        this._pending.delete(link);
        if (this._link) {
            this._leaveRemote(false, undefined, 'peer-reconnected');
            this._endControlled();
            const old = this._link;
            this._link = null;
            old.close('replaced');
        }
        this._link = link;
        this._note = '';
        this._peerName = typeof hello.name === 'string' && hello.name ? hello.name : link.peerAddress;
        this._remoteMons = validMons(hello.mons);
        log(`connected to ${this._peerName} (${hello.os}); local ${JSON.stringify(this._localMons())} ` +
            `remote ${JSON.stringify(this._remoteMons)}`);
        this._lastClip = null;
        this._readClipboard(false);     // 記住目前的剪貼簿，不要一連上就蓋掉對方的
        this._emitStatus();
    }

    _onClose(link, reason) {
        this._pending.delete(link);
        if (link === this._link)
            log(`link closed: ${reason}`);
        if (reason === 'replaced')     // 另一台重新連線，新的已經接上了
            return;
        if (reason === 'bad-password')
            this._note = 'bad-password';
        else if (reason !== 'stopped' && this._host())
            this._note = 'connect-failed';
        if (reason !== 'stopped' && reason !== 'replaced')
            this._scheduleDial(reason === 'bad-password' ? RETRY_BAD_PASSWORD : RETRY_SECONDS);
        if (link !== this._link) {
            this._emitStatus();
            return;
        }
        this._link = null;
        this._stopXfer();
        this._leaveRemote(false, undefined, 'disconnected');
        this._endControlled();
        this._emitStatus();
    }

    _onMessage(msg) {
        switch (msg.t) {
        case 'screen': {
            // 另一台的螢幕排列真的變了：控制中的話先把控制權還回來
            const mons = validMons(msg.mons);
            log(`peer monitors ${JSON.stringify(mons)}${sameMons(mons, this._remoteMons) ? ' (same)' : ''}`);
            if (sameMons(mons, this._remoteMons))
                break;
            this._leaveRemote(true, undefined, 'peer-monitors-changed');
            this._remoteMons = mons;
            break;
        }
        case 'enter':
            log(`peer enters at ${msg.x},${msg.y} (was ${this._mode})`);
            // 兩邊同時想控制對方：讓給對方
            this._leaveRemote(false, undefined, 'peer-entered');
            this._mode = 'controlled';
            this._inject(msg);
            this._emitStatus();
            break;
        case 'leave':
            log('peer leaves');
            this._endControlled();
            this._emitStatus();
            break;
        case 'move': case 'btn': case 'wheel': case 'key':
            if (this._mode === 'controlled')
                this._inject(msg);
            break;
        case 'clip':
            if (typeof msg.text === 'string' && this._clipOn()) {
                this._lastClip = msg.text;
                St.Clipboard.get_default().set_text(St.ClipboardType.CLIPBOARD, msg.text);
            }
            break;
        case 'xstart':
            this._xIn?.abort();
            this._xIn = null;
            if (!this._clipOn())
                break;
            try {
                this._xIn = new Incoming(msg);
                log(`receiving ${this._xIn.kind} (${this._xIn.entries.length} entries, ${this._xIn.total} bytes)`);
            } catch (e) {
                log(`ignored incoming ${msg.kind}: ${e.message}`);
            }
            break;
        case 'xdata':
            if (this._xIn && this._xIn.id === msg.id) {
                try {
                    this._xIn.write(msg.d);
                } catch (e) {
                    log(`receive failed: ${e.message}`);
                    this._xIn.abort();
                    this._xIn = null;
                }
            }
            break;
        case 'xend':
            if (this._xIn && this._xIn.id === msg.id) {
                const x = this._xIn;
                this._xIn = null;
                try {
                    this._applyIncoming(x, x.finish());
                    cleanRecv(x.id);
                } catch (e) {
                    log(`receive failed: ${e.message}`);
                    x.abort();
                }
            }
            break;
        case 'xcancel':
            if (this._xIn && this._xIn.id === msg.id) {
                this._xIn.abort();
                this._xIn = null;
            }
            break;
        }
    }

    // ───────────────────────── 被控制：模擬輸入 ─────────────────────────

    _inject(msg) {
        const now = GLib.get_monotonic_time();
        switch (msg.t) {
        case 'enter': case 'move':
            if (Number.isFinite(msg.x) && Number.isFinite(msg.y))
                this._vPointer.notify_absolute_motion(now, msg.x, msg.y);
            break;
        case 'btn': {
            const code = CLUTTER_FROM_WIRE[msg.b];
            if (!code)
                break;
            if (msg.d) {
                this._heldButtons.add(code);
                this._vPointer.notify_button(now, code, Clutter.ButtonState.PRESSED);
            } else if (this._heldButtons.delete(code)) {
                this._vPointer.notify_button(now, code, Clutter.ButtonState.RELEASED);
            }
            break;
        }
        case 'wheel': {
            const acc = this._wheelAcc;
            acc.x += Number(msg.x) || 0;
            acc.y += Number(msg.y) || 0;
            const D = Clutter.ScrollDirection;
            while (acc.y >= 120) {
                acc.y -= 120;
                this._vPointer.notify_discrete_scroll(now, D.UP, Clutter.ScrollSource.WHEEL);
            }
            while (acc.y <= -120) {
                acc.y += 120;
                this._vPointer.notify_discrete_scroll(now, D.DOWN, Clutter.ScrollSource.WHEEL);
            }
            while (acc.x >= 120) {
                acc.x -= 120;
                this._vPointer.notify_discrete_scroll(now, D.RIGHT, Clutter.ScrollSource.WHEEL);
            }
            while (acc.x <= -120) {
                acc.x += 120;
                this._vPointer.notify_discrete_scroll(now, D.LEFT, Clutter.ScrollSource.WHEEL);
            }
            break;
        }
        case 'key': {
            const c = msg.c;
            if (!Number.isInteger(c) || c <= 0 || c > 767)
                break;
            if (msg.d) {
                // Windows 長按會一直送「按下」；GNOME 自己會連發，重複的不要再送
                if (this._heldKeys.has(c))
                    break;
                this._heldKeys.add(c);
                this._vKeyboard.notify_key(now, c, Clutter.KeyState.PRESSED);
            } else if (this._heldKeys.delete(c)) {
                this._vKeyboard.notify_key(now, c, Clutter.KeyState.RELEASED);
            }
            break;
        }
        }
    }

    _endControlled() {
        if (this._mode !== 'controlled')
            return;
        this._mode = 'local';
        const now = GLib.get_monotonic_time();
        for (const c of this._heldKeys)
            this._vKeyboard?.notify_key(now, c, Clutter.KeyState.RELEASED);
        for (const b of this._heldButtons)
            this._vPointer?.notify_button(now, b, Clutter.ButtonState.RELEASED);
        this._heldKeys.clear();
        this._heldButtons.clear();
        this._wheelAcc = {x: 0, y: 0};
        // 對方剛把游標留在邊緣：要先離開邊緣，碰到才算要切換，不然會馬上被彈回去
        this._edgeArmed = false;
    }

    // ───────────────────────── 控制對方 ─────────────────────────

    _pollEdge() {
        if (this._mode !== 'local' || !this._link || !this._remoteMons.length)
            return;
        if (Main.modalCount > 0 || restricted())
            return;
        if (GLib.get_monotonic_time() < this._cooldownUntil)
            return;
        const [x, y, mods] = global.get_pointer();
        if (mods & BUTTON_MASK)       // 拖曳中不切換
            return;
        const local = bbox(this._localMons());
        if (!atEdge(this._side(), local, x, y))
            this._edgeArmed = true;
        else if (this._edgeArmed !== false)
            this._enterRemote(x, y);
    }

    _enterRemote(x, y) {
        const grab = Main.pushModal(this._grabActor, {actionMode: Shell.ActionMode.NONE});
        if (grab.get_seat_state() !== Clutter.GrabState.ALL) {
            Main.popModal(grab);
            return;
        }
        this._grab = grab;
        this._mode = 'controlling';
        this._fwdKeys = new Set();
        this._fwdButtons = new Set();
        this._scrollAcc = {x: 0, y: 0};
        const [rx, ry] = entryPoint(this._side(), bbox(this._localMons()), this._remoteMons, x, y);
        this._vx = rx;
        this._vy = ry;
        this._sentX = Math.round(rx);
        this._sentY = Math.round(ry);
        this._link.send({t: 'enter', x: this._sentX, y: this._sentY});
        log(`enter from local ${x},${y} -> remote ${this._sentX},${this._sentY}; ` +
            `local ${JSON.stringify(this._localMons())} remote ${JSON.stringify(this._remoteMons)}`);

        this._cursor.set_pointer_visible(false);
        this._lastX = x;
        this._lastY = y;
        this._park();
        this._emitStatus();
    }

    // sendLeave：要不要通知對方（連線斷了就不用）；f：從哪個位置回來（undefined＝游標留在中間）
    _leaveRemote(sendLeave, f, why = '') {
        if (this._mode !== 'controlling')
            return;
        log(`leave (${why}) at remote ${Math.round(this._vx)},${Math.round(this._vy)}` +
            (f !== undefined ? ` exit ${f.toFixed(3)}` : ''));
        this._mode = 'local';
        if (sendLeave && this._link) {
            for (const c of this._fwdKeys)
                this._link.send({t: 'key', c, d: 0});
            for (const b of this._fwdButtons)
                this._link.send({t: 'btn', b, d: 0});
            this._link.send({t: 'leave'});
        }
        if (this._grab) {
            try {
                Main.popModal(this._grab);
            } catch (e) {
                logError(e, 'KMBridge popModal');
            }
            this._grab = null;
        }
        if (f !== undefined) {
            const [x, y] = exitPoint(this._side(), this._localMons(), f);
            this._seat.warp_pointer(x, y);
        }
        this._cursor.set_pointer_visible(true);
        this._cooldownUntil = GLib.get_monotonic_time() + COOLDOWN_US;
        this._emitStatus();
    }

    // 藏起來的游標拉回主螢幕中間，免得碰到螢幕邊緣就算不出移動量
    _park() {
        const m = Main.layoutManager.primaryMonitor ?? Main.layoutManager.monitors[0];
        this._parkX = Math.round(m.x + m.width / 2);
        this._parkY = Math.round(m.y + m.height / 2);
        this._parkR = Math.max(Math.min(m.width, m.height) / 4, 50);
        this._stale = [this._lastX, this._lastY];   // 拉回去之前送出、還沒處理的事件用舊的位置算
        this._seat.warp_pointer(this._parkX, this._parkY);
        this._lastX = this._parkX;
        this._lastY = this._parkY;
    }

    _onMotion(ex, ey) {
        // 螢幕排列變動等情況下 mutter 可能把游標又顯示出來，控制中要一直藏著
        if (this._mode === 'controlling' && this._cursor.get_pointer_visible())
            this._cursor.set_pointer_visible(false);
        let dx, dy;
        const s = this._stale;
        if (s && Math.hypot(ex - s[0], ey - s[1]) < Math.hypot(ex - this._lastX, ey - this._lastY)) {
            dx = ex - s[0];
            dy = ey - s[1];
            this._stale = [ex, ey];
        } else {
            this._stale = null;
            dx = ex - this._lastX;
            dy = ey - this._lastY;
            this._lastX = ex;
            this._lastY = ey;
        }
        if (dx || dy) {
            const speed = this._settings.get_double('speed');
            this._moveVirtual(dx * speed, dy * speed);
        }
        if (this._mode === 'controlling' && !this._stale &&
            (Math.abs(ex - this._parkX) > this._parkR || Math.abs(ey - this._parkY) > this._parkR))
            this._park();
    }

    _moveVirtual(dx, dy) {
        const r = step(this._side(), this._remoteMons, this._vx, this._vy, dx, dy);
        if (r.exit !== undefined) {
            this._leaveRemote(true, r.exit, 'edge');
            return;
        }
        this._vx = r.x;
        this._vy = r.y;
        const ix = Math.round(r.x), iy = Math.round(r.y);
        if (ix !== this._sentX || iy !== this._sentY) {
            this._sentX = ix;
            this._sentY = iy;
            this._link.send({t: 'move', x: ix, y: iy});
        }
    }

    _onGrabEvent(event) {
        if (this._mode !== 'controlling' || !this._link)
            return Clutter.EVENT_PROPAGATE;
        const T = Clutter.EventType;
        switch (event.type()) {
        case T.MOTION: {
            const [x, y] = event.get_coords();
            this._onMotion(x, y);
            break;
        }
        case T.BUTTON_PRESS: case T.BUTTON_RELEASE: {
            const b = WIRE_FROM_CLUTTER[event.get_button()];
            if (!b)
                break;
            if (event.type() === T.BUTTON_PRESS) {
                this._fwdButtons.add(b);
                this._link.send({t: 'btn', b, d: 1});
            } else if (this._fwdButtons.delete(b)) {
                this._link.send({t: 'btn', b, d: 0});
            }
            break;
        }
        case T.SCROLL:
            this._onScroll(event);
            break;
        case T.KEY_PRESS: case T.KEY_RELEASE: {
            const c = event.get_key_code() - 8;
            if (c <= 0)
                break;
            if (event.type() === T.KEY_PRESS) {
                if (c === KEY_ESC && KEY_CTRL.some(k => this._fwdKeys.has(k)) &&
                    KEY_ALT.some(k => this._fwdKeys.has(k))) {
                    this._leaveRemote(true, undefined, 'ctrl-alt-esc');
                    break;
                }
                this._fwdKeys.add(c);
                this._link.send({t: 'key', c, d: 1});
            } else if (this._fwdKeys.delete(c)) {
                this._link.send({t: 'key', c, d: 0});
            }
            break;
        }
        }
        return Clutter.EVENT_STOP;
    }

    _onScroll(event) {
        // 滾一格會同時有「平滑」和「一格」兩種事件，其中一個是模擬出來的，只用真的那個
        if (event.get_flags() & Clutter.EventFlags.FLAG_POINTER_EMULATED)
            return;
        const D = Clutter.ScrollDirection;
        const dir = event.get_scroll_direction();
        let wx = 0, wy = 0;
        if (dir === D.SMOOTH) {
            const [dx, dy] = event.get_scroll_delta();
            wx = dx * 120;
            wy = -dy * 120;
        } else {
            wy = dir === D.UP ? 120 : dir === D.DOWN ? -120 : 0;
            wx = dir === D.RIGHT ? 120 : dir === D.LEFT ? -120 : 0;
        }
        const acc = this._scrollAcc;
        acc.x += wx;
        acc.y += wy;
        const sx = Math.trunc(acc.x), sy = Math.trunc(acc.y);
        if (sx || sy) {
            acc.x -= sx;
            acc.y -= sy;
            this._link.send({t: 'wheel', x: sx, y: sy});
        }
    }

    // ───────────────────────── 剪貼簿 ─────────────────────────

    // 鎖定／登入畫面不同步剪貼簿：別人不能趁鎖定時拿走或塞東西進來
    _clipOn() {
        return this._settings.get_boolean('clipboard') && !restricted();
    }

    _readClipboard(send) {
        if (!this._link || !this._clipOn())
            return;
        const clip = St.Clipboard.get_default();
        if (send) {
            // 檔案優先（檔案管理員複製檔案時也會附上路徑文字），再來是圖片，最後才是文字
            const types = clip.get_mimetypes(CB) ?? [];
            const fileMime = types.includes(FILES_MIME) ? FILES_MIME : types.includes('text/uri-list') ? 'text/uri-list' : null;
            if (fileMime) {
                clip.get_content(CB, fileMime, (c, bytes) => {
                    if (!this._sendFiles(bytes, fileMime))
                        this._readText(true);
                });
                return;
            }
            // 圖片：有文字的話當文字送（例如從試算表複製的儲存格也會附一張圖）
            const hasText = types.some(t => t.startsWith('text/plain') || ['UTF8_STRING', 'STRING', 'TEXT'].includes(t));
            if (types.includes('image/png') && !hasText) {
                clip.get_content(CB, 'image/png', (c, bytes) => this._sendImage(bytes));
                return;
            }
        }
        this._readText(send);
    }

    // 回傳 false：其實不是檔案（例如網址），當文字處理
    _sendFiles(bytes, mime) {
        const text = bytes ? textDecoder.decode(bytes.toArray()) : '';
        let lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l);
        if (mime === FILES_MIME)
            lines = lines.slice(1);      // 第一行是 copy 或 cut
        const uris = lines.filter(l => l.startsWith('file://'));
        if (!uris.length)
            return false;
        // 從另一台收到的（還在接收資料夾裡）不要再送回去
        const root = `${recvRoot().get_path()}/`;
        if (uris.every(u => (Gio.File.new_for_uri(u).get_path() ?? '').startsWith(root))) {
            log('not sending files: received from peer');
            return true;
        }
        if (!this._link)
            return true;
        if (this._dupX(`f:${uris.join('\n')}`)) {
            log('not sending files: same as just now');
            return true;
        }
        const list = listFiles(uris.map(u => Gio.File.new_for_uri(u)));
        if (list.error) {
            log(`not sending files: ${list.error}`);
            if (list.error === 'too-big' || list.error === 'too-many') {
                Main.notify('鍵鼠共用', list.error === 'too-big'
                    ? `檔案太大（一次最多 ${MAX_FILES / 1024 / 1024} MB），沒有傳到另一台`
                    : '檔案太多（一次最多 5000 個），沒有傳到另一台');
            }
            return true;
        }
        this._startOut('files', list);
        return true;
    }

    _sendImage(bytes) {
        if (!bytes || !this._link)
            return;
        const data = bytes.toArray();
        if (!data.length)
            return;
        if (this._dupX(imageSig(data)))
            return;
        if (data.length > MAX_IMAGE) {
            log(`not sending image: ${data.length} bytes`);
            return;
        }
        this._startOut('image', data);
    }

    // 剛剛才送過或收到同一份（剪貼簿一次複製會通知好幾次、或是剛收到的又被當成新複製）就不送。
    // 只看幾秒內：不然同一個檔案傳過一次後，之後再複製它就永遠不會送了。
    _dupX(sig) {
        const now = GLib.get_monotonic_time();
        if (sig === this._lastXSig && now - this._lastXTime < X_DEDUP_US)
            return true;
        this._markX(sig);
        return false;
    }

    _markX(sig) {
        this._lastXSig = sig;
        this._lastXTime = GLib.get_monotonic_time();
    }

    _startOut(kind, payload) {
        this._xOut?.cancel();
        const x = new Outgoing(this._link, kind, payload, (done, ok) => {
            if (this._xOut === done)
                this._xOut = null;
            log(`sent ${kind} ${ok ? 'ok' : 'cancelled'} (${done.total} bytes)`);
        });
        this._xOut = x;
        log(`sending ${kind} (${x.total} bytes)`);
    }

    // 收完的圖片／檔案放進剪貼簿
    _applyIncoming(x, tops) {
        const clip = St.Clipboard.get_default();
        if (x.kind === 'image') {
            const [, data] = tops[0].load_contents(null);
            this._markX(imageSig(data));
            clip.set_content(CB, 'image/png', new GLib.Bytes(data));
            log(`received image (${data.length} bytes)`);
            return;
        }
        const uris = tops.map(f => f.get_uri());
        this._markX(`f:${uris.join('\n')}`);
        clip.set_content(CB, FILES_MIME, new GLib.Bytes(textEncoder.encode(`copy\n${uris.join('\n')}`)));
        log(`received ${tops.length} files (${x.total} bytes)`);
        if (GLib.get_monotonic_time() - x.started > NOTIFY_AFTER_US)
            Main.notify('鍵鼠共用', `收到 ${tops.length} 個檔案／資料夾，可以貼上了`);
    }

    _stopXfer() {
        this._xOut?.cancel();
        this._xOut = null;
        this._xIn?.abort();
        this._xIn = null;
    }

    _readText(send) {
        St.Clipboard.get_default().get_text(CB, (clip, text) => {
            if (typeof text !== 'string' || !text || text === this._lastClip)
                return;
            this._lastClip = text;
            if (send && this._link && text.length <= MAX_CLIP)
                this._link.send({t: 'clip', text});
        });
    }
}

// ───────────────────────── 頂端列圖示 ─────────────────────────

const Indicator = GObject.registerClass(
class Indicator extends PanelMenu.Button {
    _init(ext) {
        super._init(0.0, 'KMBridge');
        this._ext = ext;
        const box = new St.BoxLayout({style_class: 'panel-status-indicators-box'});
        this._icon = new St.Icon({icon_name: 'input-mouse-symbolic', style_class: 'system-status-icon'});
        this._dot = new St.Widget({y_align: Clutter.ActorAlign.CENTER});
        box.add_child(this._icon);
        box.add_child(this._dot);
        this.add_child(box);
        this._lastState = null;

        this._statusItem = new PopupMenu.PopupMenuItem('', {reactive: false});
        this._statusItem.label.clutter_text.line_wrap = true;
        this.menu.addMenuItem(this._statusItem);
        this._ipItem = new PopupMenu.PopupMenuItem('', {reactive: false});
        this.menu.addMenuItem(this._ipItem);
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const settings = ext.getSettings();
        this._enabledItem = new PopupMenu.PopupSwitchMenuItem('啟用鍵鼠共用', settings.get_boolean('enabled'));
        this._enabledItem.connect('toggled', (item, state) => settings.set_boolean('enabled', state));
        this._settingsId = settings.connect('changed::enabled', () =>
            this._enabledItem.setToggleState(settings.get_boolean('enabled')));
        this.menu.addMenuItem(this._enabledItem);
        this.menu.addAction('設定…', () => ext.openPreferences());

        this.menu.connect('open-state-changed', (menu, open) => {
            if (open)
                this._showIp();
        });
        this.connect('destroy', () => settings.disconnect(this._settingsId));
    }

    setStatus(bridge) {
        const state = bridge.state;
        this._statusItem.label.text = `${STATE_LABELS[state]}　${bridge.status}`;
        this._icon.opacity = state === 'off' ? 110 : 255;
        this._dot.visible = state !== 'off';
        this._dot.style = `width: 8px; height: 8px; border-radius: 4px; margin-left: 2px; background-color: ${STATE_COLORS[state]};`;

        // 連上／斷線時跳通知（剛啟動時不跳）
        const was = this._lastState === 'connected' || this._lastState === 'active';
        const now = state === 'connected' || state === 'active';
        if (this._lastState !== null && was !== now && state !== 'off' && !restricted())   // 自己關掉的不用通知
            Main.notify('鍵鼠共用', now ? `已連線 ${bridge.peerName}` : `跟 ${this._lastPeer} 的連線中斷了`);
        this._lastState = state;
        if (now)
            this._lastPeer = bridge.peerName;
    }

    _showIp() {
        try {
            const proc = Gio.Subprocess.new(['hostname', '-I'], Gio.SubprocessFlags.STDOUT_PIPE);
            proc.communicate_utf8_async(null, null, (p, res) => {
                try {
                    const [, out] = p.communicate_utf8_finish(res);
                    const ips = (out || '').trim().split(/\s+/).filter(a => a && isPrivateAddress(a) && !a.includes(':'));
                    if (this._ipItem)
                        this._ipItem.label.text = `這台的 IP：${ips.join('、') || '（沒有區網 IP）'}`;
                } catch (e) {}
            });
        } catch (e) {}
    }

    destroy() {
        this._ipItem = null;
        super.destroy();
    }
});

export default class KMBridgeExtension extends Extension {
    enable() {
        const greeter = Main.sessionMode.isGreeter;
        if (!greeter) {
            this._indicator = new Indicator(this);
            Main.panel.addToStatusArea(this.uuid, this._indicator);
            this._updateIndicator();
            this._sessionId = Main.sessionMode.connect('updated', () => this._updateIndicator());
        }
        const settings = greeter ? this._loginScreenSettings() : this.getSettings();
        this._bridge = new Bridge(settings, bridge => this._indicator?.setStatus(bridge));
        this._bridge.start();
        this._indicator?.setStatus(this._bridge);
    }

    disable() {
        if (this._sessionId) {
            Main.sessionMode.disconnect(this._sessionId);
            this._sessionId = 0;
        }
        this._bridge?.stop();
        this._bridge = null;
        this._indicator?.destroy();
        this._indicator = null;
    }

    // 鎖定時把頂端列圖示藏起來
    _updateIndicator() {
        if (this._indicator)
            this._indicator.container.visible = !restricted();
    }

    // 登入畫面：設定只放在記憶體裡（gdm 帳號不保存），內容來自 LOGIN_CONF
    _loginScreenSettings() {
        const source = Gio.SettingsSchemaSource.new_from_directory(
            this.dir.get_child('schemas').get_path(), Gio.SettingsSchemaSource.get_default(), false);
        const settings = new Gio.Settings({
            settings_schema: source.lookup(this.metadata['settings-schema'], true),
            backend: Gio.memory_settings_backend_new(),
        });
        let conf = {};
        try {
            const [, bytes] = Gio.File.new_for_path(LOGIN_CONF).load_contents(null);
            conf = JSON.parse(textDecoder.decode(bytes));
        } catch (e) {
            log(`login screen: cannot read ${LOGIN_CONF}: ${e.message}`);
        }
        settings.set_boolean('enabled', conf.enabled === true);
        settings.set_boolean('clipboard', false);
        for (const key of ['password', 'peer-host', 'side']) {
            if (typeof conf[key] === 'string')
                settings.set_string(key, conf[key]);
        }
        if (Number.isInteger(conf.port) && conf.port >= 1024 && conf.port <= 65535)
            settings.set_int('port', conf.port);
        if (typeof conf.speed === 'number' && conf.speed >= 0.3 && conf.speed <= 4)
            settings.set_double('speed', conf.speed);
        log(`login screen mode (${conf.enabled === true ? 'enabled' : 'disabled'})`);
        return settings;
    }
}
