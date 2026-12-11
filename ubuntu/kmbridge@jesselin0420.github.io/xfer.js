// KMBridge 鍵鼠共用：剪貼簿的圖片和檔案傳輸（協定在 net.js 開頭）
//
// 送：一小塊一小塊讀檔、送出；連線上還有很多沒送出去的資料時先等，滑鼠鍵盤的訊息才不會被塞住。
//     加密在 GNOME Shell 裡用 JavaScript 做，所以每送一塊就讓桌面先忙自己的，畫面才不會卡。
// 收：寫到 ~/.cache/kmbridge/recv/<id>/，收完才放進剪貼簿；上一次收的會刪掉。

import GLib from 'gi://GLib';
import Gio from 'gi://Gio';

export const MAX_IMAGE = 50 * 1024 * 1024;
export const MAX_FILES = 500 * 1024 * 1024;
export const MAX_ENTRIES = 5000;
const CHUNK = 48 * 1024;
const PENDING_LIMIT = 256 * 1024;

const encoder = new TextEncoder();

export function recvRoot() {
    return Gio.File.new_for_path(GLib.build_filenamev([GLib.get_user_cache_dir(), 'kmbridge', 'recv']));
}

function newId() {
    return GLib.uuid_string_random().replace(/-/g, '').slice(0, 16);
}

// 對方給的相對路徑：只接受一般的名字，不能跳出接收資料夾
export function safeRelPath(p) {
    if (typeof p !== 'string' || !p || p.length > 4096)
        return null;
    const parts = p.split('/');
    for (const part of parts) {
        if (!part || part === '.' || part === '..' || part.includes('\0') || part.includes('\\') ||
            encoder.encode(part).length > 255)
            return null;
    }
    return parts.join('/');
}

export function deleteRecursive(file) {
    try {
        const type = file.query_file_type(Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
        if (type === Gio.FileType.DIRECTORY) {
            const en = file.enumerate_children('standard::name', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
            let info;
            while ((info = en.next_file(null)))
                deleteRecursive(file.get_child(info.get_name()));
            en.close(null);
        }
        file.delete(null);
    } catch (e) {}
}

// 列出要送的檔案：最上層那幾個，資料夾的話往下全部列出來（資料夾排在內容前面）
// 回傳 {entries:[{p, n} | {p, dir:1}], sources:[Gio.File | null], total} 或 {error}
export function listFiles(files) {
    const entries = [], sources = [];
    let total = 0;
    const seen = new Set();
    const walk = (file, rel) => {
        if (entries.length >= MAX_ENTRIES)
            throw new Error('too-many');
        const info = file.query_info('standard::type,standard::size', Gio.FileQueryInfoFlags.NONE, null);
        const type = info.get_file_type();
        if (type === Gio.FileType.DIRECTORY) {
            entries.push({p: rel, dir: 1});
            sources.push(null);
            const en = file.enumerate_children('standard::name', Gio.FileQueryInfoFlags.NONE, null);
            const names = [];
            let ci;
            while ((ci = en.next_file(null)))
                names.push(ci.get_name());
            en.close(null);
            for (const name of names.sort())
                walk(file.get_child(name), `${rel}/${name}`);
        } else if (type === Gio.FileType.REGULAR) {
            const n = info.get_size();
            total += n;
            if (total > MAX_FILES)
                throw new Error('too-big');
            entries.push({p: rel, n});
            sources.push(file);
        }
        // 其他種類（裝置、socket 等）跳過
    };
    try {
        for (const f of files) {
            let name = f.get_basename();
            if (!name || name === '/')
                continue;
            // 兩個同名的最上層（來自不同資料夾）：第二個加編號
            for (let i = 2; seen.has(name); i++)
                name = `${f.get_basename()} (${i})`;
            seen.add(name);
            walk(f, name);
        }
    } catch (e) {
        return {error: e.message === 'too-big' || e.message === 'too-many' ? e.message : 'read-failed'};
    }
    if (!entries.length)
        return {error: 'empty'};
    return {entries, sources, total};
}

// ───────────────────────── 送 ─────────────────────────

export class Outgoing {
    // link：net.js 的 Link；kind：'image' | 'files'
    // image：data 是 Uint8Array（PNG）；files：listFiles 的結果
    constructor(link, kind, payload, onDone) {
        this.id = newId();
        this._link = link;
        this._kind = kind;
        this._onDone = onDone;
        this._cancel = new Gio.Cancellable();
        this._timer = 0;
        this._done = false;
        if (kind === 'image') {
            this._data = payload;
            this._off = 0;
            this._entries = [{p: 'image.png', n: payload.length}];
            this.total = payload.length;
        } else {
            this._entries = payload.entries;
            this._sources = payload.sources;
            this.total = payload.total;
            this._fi = -1;          // 正在送第幾個 entry
            this._stream = null;
            this._left = 0;
        }
        this._link.send({t: 'xstart', id: this.id, kind, files: this._entries});
        this._schedule(0);
    }

    cancel() {
        this._finish(false);
    }

    _finish(ok) {
        if (this._done)
            return;
        this._done = true;
        this._cancel.cancel();
        if (this._timer)
            GLib.source_remove(this._timer);
        this._timer = 0;
        try {
            this._stream?.close(null);
        } catch (e) {}
        this._stream = null;
        if (!this._link.closed)
            this._link.send(ok ? {t: 'xend', id: this.id} : {t: 'xcancel', id: this.id});
        this._onDone?.(this, ok);
    }

    // delay 0：讓桌面先處理完別的事（低優先），再送下一塊
    _schedule(delay) {
        if (this._done || this._timer)
            return;
        const cb = () => {
            this._timer = 0;
            this._pump();
            return GLib.SOURCE_REMOVE;
        };
        this._timer = delay ? GLib.timeout_add(GLib.PRIORITY_LOW, delay, cb) : GLib.idle_add(GLib.PRIORITY_LOW, cb);
    }

    _sendChunk(bytes) {
        this._link.send({t: 'xdata', id: this.id, d: GLib.base64_encode(bytes)});
    }

    _pump() {
        if (this._done)
            return;
        if (this._link.closed) {
            this._finish(false);
            return;
        }
        if (this._link.pending > PENDING_LIMIT) {
            this._schedule(10);
            return;
        }
        if (this._kind === 'image') {
            const part = this._data.subarray(this._off, this._off + CHUNK);
            this._off += part.length;
            if (part.length)
                this._sendChunk(part);
            if (this._off >= this._data.length)
                this._finish(true);
            else
                this._schedule(0);
            return;
        }
        if (!this._stream) {
            // 下一個有內容的檔案
            for (;;) {
                this._fi++;
                if (this._fi >= this._entries.length) {
                    this._finish(true);
                    return;
                }
                const e = this._entries[this._fi];
                if (!e.dir && e.n > 0)
                    break;
            }
            try {
                this._stream = this._sources[this._fi].read(null);
            } catch (e) {
                this._finish(false);
                return;
            }
            this._left = this._entries[this._fi].n;
        }
        this._stream.read_bytes_async(Math.min(CHUNK, this._left), GLib.PRIORITY_LOW, this._cancel, (s, res) => {
            if (this._done)
                return;
            let bytes;
            try {
                bytes = s.read_bytes_finish(res).toArray();
            } catch (e) {
                this._finish(false);
                return;
            }
            if (!bytes.length) {        // 檔案在送的時候變小了
                this._finish(false);
                return;
            }
            this._sendChunk(bytes);
            this._left -= bytes.length;
            if (this._left <= 0) {
                try {
                    this._stream.close(null);
                } catch (e) {}
                this._stream = null;
            }
            this._schedule(0);
        });
    }
}

// ───────────────────────── 收 ─────────────────────────

export class Incoming {
    // 檢查不過就丟例外（呼叫的人當作沒收到）
    constructor(msg) {
        if (typeof msg.id !== 'string' || !/^[A-Za-z0-9]{1,40}$/.test(msg.id))
            throw new Error('bad id');
        if (msg.kind !== 'image' && msg.kind !== 'files')
            throw new Error('bad kind');
        if (!Array.isArray(msg.files) || !msg.files.length || msg.files.length > MAX_ENTRIES)
            throw new Error('bad files');
        this.id = msg.id;
        this.kind = msg.kind;
        this.entries = [];
        let total = 0;
        const dirs = new Set();
        for (const f of msg.files) {
            const p = safeRelPath(f?.p);
            if (!p)
                throw new Error('bad path');
            const parent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
            if (parent && !dirs.has(parent))
                throw new Error('parent first');
            if (f.dir) {
                dirs.add(p);
                this.entries.push({p, dir: true});
            } else {
                const n = f.n;
                if (!Number.isSafeInteger(n) || n < 0)
                    throw new Error('bad size');
                total += n;
                this.entries.push({p, n});
            }
        }
        if (total > (this.kind === 'image' ? MAX_IMAGE : MAX_FILES))
            throw new Error('too big');
        if (this.kind === 'image' && (this.entries.length !== 1 || this.entries[0].dir))
            throw new Error('bad image');
        this.total = total;
        this.started = GLib.get_monotonic_time();
        this.dir = recvRoot().get_child(this.id);
        deleteRecursive(this.dir);
        this.dir.make_directory_with_parents(null);
        for (const e of this.entries) {
            if (e.dir)
                this._file(e.p).make_directory(null);
        }
        this._fi = -1;
        this._out = null;
        this._left = 0;
        this._advance();
    }

    _file(p) {
        return this.dir.resolve_relative_path(p);
    }

    // 換到下一個要寫的檔案（大小 0 的直接建立）
    _advance() {
        for (;;) {
            this._fi++;
            if (this._fi >= this.entries.length) {
                this._out = null;
                return;
            }
            const e = this.entries[this._fi];
            if (e.dir)
                continue;
            const out = this._file(e.p).create(Gio.FileCreateFlags.NONE, null);
            if (e.n === 0) {
                out.close(null);
                continue;
            }
            this._out = out;
            this._left = e.n;
            return;
        }
    }

    write(b64) {
        if (typeof b64 !== 'string')
            throw new Error('bad data');
        let data = GLib.base64_decode(b64);
        while (data.length) {
            if (!this._out)
                throw new Error('too much data');
            const n = Math.min(this._left, data.length);
            this._out.write_all(data.subarray(0, n), null);
            data = data.subarray(n);
            this._left -= n;
            if (this._left === 0) {
                this._out.close(null);
                this._advance();
            }
        }
    }

    // 收完：回傳最上層的 Gio.File（kind 是 image 時就是那個 PNG）
    finish() {
        if (this._out || this._fi < this.entries.length)
            throw new Error('incomplete');
        return this.entries.filter(e => !e.p.includes('/')).map(e => this._file(e.p));
    }

    abort() {
        try {
            this._out?.close(null);
        } catch (e) {}
        this._out = null;
        deleteRecursive(this.dir);
    }
}

// 接收資料夾裡除了 keepId 以外的都刪掉（上一次收的）
export function cleanRecv(keepId) {
    const root = recvRoot();
    try {
        const en = root.enumerate_children('standard::name', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
        let info;
        while ((info = en.next_file(null))) {
            if (info.get_name() !== keepId)
                deleteRecursive(root.get_child(info.get_name()));
        }
        en.close(null);
    } catch (e) {}
}
