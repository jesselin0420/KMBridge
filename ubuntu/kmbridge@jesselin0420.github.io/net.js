// KMBridge 鍵鼠共用：連線、加密、螢幕幾何（不依賴 GNOME Shell，可以單獨用 gjs 測試）
//
// 協定（Windows 版 KMBridge.cs 要跟這裡完全一樣）：
//   1. 連上後雙方各送一行明文： "KMB1 <32 個十六進位字元的亂數>\n"
//   2. master = SHA256(密碼 UTF-8 ‖ Ubuntu 端亂數 ‖ Windows 端亂數)
//      Ubuntu→Windows 用 ChaCha20(SHA256("s2c" ‖ master))，Windows→Ubuntu 用 ChaCha20(SHA256("c2s" ‖ master))
//      （RFC 8439 的 ChaCha20，nonce 全 0、計數從 0 開始，整條連線當一個串流）
//   3. 之後是加密過的「一行一個 JSON」。第一行必須是 {"t":"hello","magic":"kmbridge",...}，
//      解不出來就代表兩邊密碼不一樣
//
// 訊息（座標一律是「被控制那一台」自己的桌面座標）：
//   hello  {mons:[[x,y,w,h],...], os, name}     screen {mons}   螢幕排列改變
//   enter  {x,y}   開始控制對方                  leave  {}       控制權還回去
//   move   {x,y}   btn {b:1左 2右 3中 4上一頁 5下一頁, d:1按下/0放開}
//   wheel  {x,y}   120 為一格，y 正數＝往上，x 正數＝往右
//   key    {c: Linux evdev 鍵碼, d:1/0}          clip   {text}   剪貼簿文字
//   ping   {}
//
// 剪貼簿的圖片和檔案（複製的那一台送，另一台收完放進自己的剪貼簿）：
//   xstart  {id, kind:'image'|'files', files:[{p:'資料夾/檔名', n:位元組數} 或 {p, dir:1}, ...]}
//           p 用 '/' 分隔、相對路徑；沒有 '/' 的是最上層（貼上時的那幾個）；資料夾排在它的內容前面
//           kind 是 image 時只有一個 {p:'image.png'}，內容是 PNG
//   xdata   {id, d:base64}   依 files 的順序把每個檔案的內容接在一起，切成小塊送
//   xend    {id}             全部送完        xcancel {id}   取消（剪貼簿又換了、讀檔失敗）

import GLib from 'gi://GLib';
import Gio from 'gi://Gio';

export const DEFAULT_PORT = 24860;
const MAGIC_LINE = 'KMB1';
const MAX_PENDING_WRITE = 8 * 1024 * 1024;
const MAX_LINE = 4 * 1024 * 1024;
const PING_SECONDS = 2;
const TIMEOUT_US = 8 * 1000 * 1000;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8');

// ───────────────────────── 加密 ─────────────────────────

export class ChaCha20 {
    constructor(key, nonce = new Uint8Array(12), counter = 0) {
        const s = new Uint32Array(16);
        s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
        const k = new DataView(key.buffer, key.byteOffset, 32);
        for (let i = 0; i < 8; i++)
            s[4 + i] = k.getUint32(i * 4, true);
        s[12] = counter;
        const n = new DataView(nonce.buffer, nonce.byteOffset, 12);
        for (let i = 0; i < 3; i++)
            s[13 + i] = n.getUint32(i * 4, true);
        this._s = s;
        this._x = new Uint32Array(16);
        this._ks = new Uint8Array(64);
        this._pos = 64;
    }

    _block() {
        const s = this._s, x = this._x;
        x.set(s);
        const qr = (a, b, c, d) => {
            let t;
            x[a] += x[b]; t = x[d] ^ x[a]; x[d] = (t << 16) | (t >>> 16);
            x[c] += x[d]; t = x[b] ^ x[c]; x[b] = (t << 12) | (t >>> 20);
            x[a] += x[b]; t = x[d] ^ x[a]; x[d] = (t << 8) | (t >>> 24);
            x[c] += x[d]; t = x[b] ^ x[c]; x[b] = (t << 7) | (t >>> 25);
        };
        for (let i = 0; i < 10; i++) {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
        }
        const ks = this._ks;
        for (let i = 0; i < 16; i++) {
            const v = (x[i] + s[i]) >>> 0;
            ks[i * 4] = v & 0xff;
            ks[i * 4 + 1] = (v >>> 8) & 0xff;
            ks[i * 4 + 2] = (v >>> 16) & 0xff;
            ks[i * 4 + 3] = v >>> 24;
        }
        s[12]++;
        this._pos = 0;
    }

    process(data) {
        const out = new Uint8Array(data.length);
        for (let i = 0; i < data.length; i++) {
            if (this._pos === 64)
                this._block();
            out[i] = data[i] ^ this._ks[this._pos++];
        }
        return out;
    }
}

export function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++)
        out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

export function bytesToHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function sha256(...parts) {
    const c = new GLib.Checksum(GLib.ChecksumType.SHA256);
    for (const p of parts)
        c.update(typeof p === 'string' ? encoder.encode(p) : p);
    return hexToBytes(c.get_string());
}

function randomBytes(n) {
    const stream = Gio.File.new_for_path('/dev/urandom').read(null);
    try {
        return stream.read_bytes(n, null).toArray();
    } finally {
        stream.close(null);
    }
}

export function deriveKeys(password, serverNonce, clientNonce) {
    const master = sha256(password, serverNonce, clientNonce);
    return {s2c: sha256('s2c', master), c2s: sha256('c2s', master)};
}

// ───────────────────────── 只接受區網位址 ─────────────────────────

export function isPrivateAddress(addr) {
    let a = addr.toLowerCase();
    if (a.startsWith('::ffff:'))
        a = a.substring(7);
    const m = a.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
    if (m) {
        const [o1, o2] = [Number(m[1]), Number(m[2])];
        return o1 === 10 || o1 === 127 ||
            (o1 === 172 && o2 >= 16 && o2 <= 31) ||
            (o1 === 192 && o2 === 168) ||
            (o1 === 169 && o2 === 254);
    }
    return a === '::1' || /^fe[89ab]/.test(a) || /^f[cd]/.test(a);
}

// ───────────────────────── 一條連線 ─────────────────────────
//
// handlers: getHello() → 物件, onReady(link, hello), onMessage(link, msg), onClose(link, reason)
// reason: 'bad-password' | 'not-kmbridge' | 'timeout' | 'closed' | 'error' | 'replaced' | 'stopped'

export class Link {
    constructor(conn, isServer, password, handlers) {
        this.conn = conn;
        this.ready = false;
        this.peerAddress = '';
        try {
            this.peerAddress = conn.get_remote_address().get_address().to_string();
        } catch (e) {}

        this._isServer = isServer;
        this._password = password;
        this._h = handlers;
        this._closed = false;
        this._cancel = new Gio.Cancellable();
        this._in = conn.get_input_stream();
        this._out = conn.get_output_stream();
        this._myNonce = randomBytes(16);
        this._raw = new Uint8Array(0);   // 還沒收到對方亂數前的明文
        this._recv = null;
        this._send = null;
        this._lineParts = [];
        this._lineLen = 0;
        this._queue = [];
        this._queued = 0;
        this._inflight = 0;
        this._writing = false;
        this._lastRecv = GLib.get_monotonic_time();
        this._started = this._lastRecv;

        try {
            const sock = conn.get_socket();
            sock.set_keepalive(true);
            sock.set_option(6 /* IPPROTO_TCP */, 1 /* TCP_NODELAY */, 1);
        } catch (e) {}

        this._enqueue(encoder.encode(`${MAGIC_LINE} ${bytesToHex(this._myNonce)}\n`));
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, PING_SECONDS, () => {
            const now = GLib.get_monotonic_time();
            if (now - this._lastRecv > TIMEOUT_US || (!this.ready && now - this._started > TIMEOUT_US)) {
                this._timer = 0;
                this.close(this.ready ? 'timeout' : 'bad-password');
                return GLib.SOURCE_REMOVE;
            }
            if (this.ready)
                this.send({t: 'ping'});
            return GLib.SOURCE_CONTINUE;
        });
        this._read();
    }

    get closed() {
        return this._closed;
    }

    // 還沒送出去的位元組（傳檔案時用來控制速度，免得塞住滑鼠鍵盤的訊息）
    get pending() {
        return this._queued + this._inflight;
    }

    send(msg) {
        if (this._closed || !this._send)
            return;
        this._enqueue(this._send.process(encoder.encode(`${JSON.stringify(msg)}\n`)));
    }

    close(reason = 'closed') {
        if (this._closed)
            return;
        this._closed = true;
        this.ready = false;
        if (this._timer) {
            GLib.source_remove(this._timer);
            this._timer = 0;
        }
        this._cancel.cancel();
        try {
            this.conn.close(null);
        } catch (e) {}
        this._h.onClose(this, reason);
    }

    // ── 讀 ──
    _read() {
        this._in.read_bytes_async(65536, GLib.PRIORITY_DEFAULT, this._cancel, (stream, res) => {
            let bytes;
            try {
                bytes = stream.read_bytes_finish(res);
            } catch (e) {
                if (!this._closed)
                    log(`KMBridge: read failed: ${e.message}`);
                this.close(this._closed ? 'stopped' : 'closed');
                return;
            }
            if (this._closed)
                return;
            if (bytes.get_size() === 0) {
                log('KMBridge: peer closed the connection (EOF)');
                this.close('closed');
                return;
            }
            this._lastRecv = GLib.get_monotonic_time();
            try {
                this._feed(bytes.toArray());
            } catch (e) {
                logError(e, 'KMBridge');
                this.close('error');
                return;
            }
            if (!this._closed)
                this._read();
        });
    }

    _feed(chunk) {
        if (this._recv) {
            this._feedPlain(this._recv.process(chunk));
            return;
        }
        const raw = new Uint8Array(this._raw.length + chunk.length);
        raw.set(this._raw);
        raw.set(chunk, this._raw.length);
        const nl = raw.indexOf(10);
        if (nl < 0) {
            this._raw = raw;
            if (raw.length > 256)
                this.close('not-kmbridge');
            return;
        }
        const m = decoder.decode(raw.subarray(0, nl)).trim().match(/^KMB1 ([0-9a-fA-F]{32})$/);
        if (!m) {
            this.close('not-kmbridge');
            return;
        }
        const peerNonce = hexToBytes(m[1].toLowerCase());
        const keys = this._isServer
            ? deriveKeys(this._password, this._myNonce, peerNonce)
            : deriveKeys(this._password, peerNonce, this._myNonce);
        this._send = new ChaCha20(this._isServer ? keys.s2c : keys.c2s);
        this._recv = new ChaCha20(this._isServer ? keys.c2s : keys.s2c);
        this._raw = null;
        this.send(this._h.getHello());
        const rest = raw.subarray(nl + 1);
        if (rest.length)
            this._feedPlain(this._recv.process(rest));
    }

    _feedPlain(data) {
        // 第一行一定是 JSON（'{' 開頭）；密碼不一樣時解出來是亂碼，馬上就知道
        if (!this._gotFirst && data.length) {
            this._gotFirst = true;
            if (data[0] !== 0x7b) {
                this.close('bad-password');
                return;
            }
        }
        let start = 0;
        for (;;) {
            const nl = data.indexOf(10, start);
            if (nl < 0)
                break;
            let line;
            if (this._lineParts.length) {
                this._lineParts.push(data.subarray(start, nl));
                line = joinBytes(this._lineParts, this._lineLen + nl - start);
                this._lineParts = [];
                this._lineLen = 0;
            } else {
                line = data.subarray(start, nl);
            }
            start = nl + 1;
            this._handleLine(line);
            if (this._closed)
                return;
        }
        if (start < data.length) {
            this._lineParts.push(data.slice(start));
            this._lineLen += data.length - start;
            // 密碼錯時解出來是亂碼，可能一直沒有換行
            if (this._lineLen > (this.ready ? MAX_LINE : 65536))
                this.close(this.ready ? 'error' : 'bad-password');
        }
    }

    _handleLine(bytes) {
        let msg;
        try {
            msg = JSON.parse(decoder.decode(bytes));
        } catch (e) {
            if (!this.ready)
                this.close('bad-password');
            return;
        }
        if (!msg || typeof msg !== 'object')
            return;
        if (!this.ready) {
            if (msg.t !== 'hello' || msg.magic !== 'kmbridge') {
                this.close('bad-password');
                return;
            }
            this.ready = true;
            this._h.onReady(this, msg);
            return;
        }
        if (msg.t !== 'ping')
            this._h.onMessage(this, msg);
    }

    // ── 寫（非同步排隊，不會卡住桌面）──
    _enqueue(bytes) {
        if (this._closed)
            return;
        this._queue.push(bytes);
        this._queued += bytes.length;
        if (this._queued > MAX_PENDING_WRITE) {
            this.close('timeout');
            return;
        }
        this._flush();
    }

    _flush() {
        if (this._writing || this._closed || !this._queue.length)
            return;
        const data = joinBytes(this._queue, this._queued);
        this._queue = [];
        this._queued = 0;
        this._writing = true;
        this._inflight = data.length;
        this._out.write_bytes_async(new GLib.Bytes(data), GLib.PRIORITY_DEFAULT, this._cancel, (stream, res) => {
            this._writing = false;
            this._inflight = 0;
            let n;
            try {
                n = stream.write_bytes_finish(res);
            } catch (e) {
                if (!this._closed)
                    log(`KMBridge: send failed: ${e.message}`);
                this.close(this._closed ? 'stopped' : 'closed');
                return;
            }
            if (n < data.length) {
                this._queue.unshift(data.subarray(n));
                this._queued += data.length - n;
            }
            this._flush();
        });
    }
}

function joinBytes(parts, total) {
    if (parts.length === 1)
        return parts[0];
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}

// ───────────────────────── 螢幕幾何 ─────────────────────────
//
// side：對方的螢幕在本機的哪一邊（'left' | 'right' | 'top' | 'bottom'）
// mons：[[x,y,w,h], ...]

export function bbox(mons) {
    if (!mons || !mons.length)
        return {x: 0, y: 0, w: 1920, h: 1080};
    let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
    for (const [x, y, w, h] of mons) {
        x1 = Math.min(x1, x); y1 = Math.min(y1, y);
        x2 = Math.max(x2, x + w); y2 = Math.max(y2, y + h);
    }
    return {x: x1, y: y1, w: x2 - x1, h: y2 - y1};
}

// 點如果落在螢幕之間的空隙，拉到最近的螢幕上
export function clampToMonitors(mons, x, y) {
    if (!mons || !mons.length)
        return [x, y];
    let best = null, bestD = Infinity;
    for (const [mx, my, mw, mh] of mons) {
        const cx = Math.min(Math.max(x, mx), mx + mw - 1);
        const cy = Math.min(Math.max(y, my), my + mh - 1);
        const d = (cx - x) ** 2 + (cy - y) ** 2;
        if (d === 0)
            return [x, y];
        if (d < bestD) {
            bestD = d;
            best = [cx, cy];
        }
    }
    return best;
}

export function atEdge(side, b, x, y) {
    switch (side) {
    case 'left': return x <= b.x;
    case 'top': return y <= b.y;
    case 'bottom': return y >= b.y + b.h - 1;
    default: return x >= b.x + b.w - 1;
    }
}

function frac(v, start, len) {
    return Math.min(Math.max((v - start) / Math.max(len, 1), 0), 0.9999);
}

// 本機游標 (x,y) 碰到邊緣 → 對方螢幕上的起點
export function entryPoint(side, local, remoteMons, x, y) {
    const r = bbox(remoteMons);
    const fy = r.y + frac(y, local.y, local.h) * r.h;
    const fx = r.x + frac(x, local.x, local.w) * r.w;
    let p;
    switch (side) {
    case 'left': p = [r.x + r.w - 1, fy]; break;
    case 'top': p = [fx, r.y + r.h - 1]; break;
    case 'bottom': p = [fx, r.y]; break;
    default: p = [r.x, fy];
    }
    return clampToMonitors(remoteMons, p[0], p[1]);
}

// 控制對方時移動 (dx,dy)：回傳 {x,y} 新位置，或 {exit: 沿著邊的比例 0~1} 表示該回本機了
export function step(side, remoteMons, vx, vy, dx, dy) {
    const r = bbox(remoteMons);
    const nx = vx + dx, ny = vy + dy;
    switch (side) {
    case 'left': if (nx > r.x + r.w - 1) return {exit: frac(vy, r.y, r.h)}; break;
    case 'top': if (ny > r.y + r.h - 1) return {exit: frac(vx, r.x, r.w)}; break;
    case 'bottom': if (ny < r.y) return {exit: frac(vx, r.x, r.w)}; break;
    default: if (nx < r.x) return {exit: frac(vy, r.y, r.h)};
    }
    const [x, y] = clampToMonitors(remoteMons, nx, ny);
    return {x, y};
}

// 回到本機時游標放的位置（離邊緣 3 像素，不會馬上又跑過去）
export function exitPoint(side, localMons, f) {
    const b = bbox(localMons);
    let p;
    switch (side) {
    case 'left': p = [b.x + 3, b.y + f * b.h]; break;
    case 'top': p = [b.x + f * b.w, b.y + 3]; break;
    case 'bottom': p = [b.x + f * b.w, b.y + b.h - 4]; break;
    default: p = [b.x + b.w - 4, b.y + f * b.h];
    }
    const [x, y] = clampToMonitors(localMons, Math.round(p[0]), Math.round(p[1]));
    return [x, y];
}
