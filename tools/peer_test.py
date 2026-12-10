#!/usr/bin/env python3
"""KMBridge 協定測試用的假 Windows 端（獨立實作，用來確認兩邊的加密和握手對得上）。
用法： python3 peer_test.py <ip> <port> <password> [move]
"""
import hashlib, json, os, socket, struct, sys, time

def chacha20_blocks(key, nonce=b'\0' * 12, counter=0):
    c = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    k = list(struct.unpack('<8I', key)); n = list(struct.unpack('<3I', nonce))
    def rotl(v, s): return ((v << s) & 0xffffffff) | (v >> (32 - s))
    while True:
        s = c + k + [counter & 0xffffffff] + n
        x = s[:]
        def qr(a, b, cc, d):
            x[a] = (x[a] + x[b]) & 0xffffffff; x[d] = rotl(x[d] ^ x[a], 16)
            x[cc] = (x[cc] + x[d]) & 0xffffffff; x[b] = rotl(x[b] ^ x[cc], 12)
            x[a] = (x[a] + x[b]) & 0xffffffff; x[d] = rotl(x[d] ^ x[a], 8)
            x[cc] = (x[cc] + x[d]) & 0xffffffff; x[b] = rotl(x[b] ^ x[cc], 7)
        for _ in range(10):
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        yield struct.pack('<16I', *[(x[i] + s[i]) & 0xffffffff for i in range(16)])
        counter += 1

class Cipher:
    def __init__(self, key, nonce=b'\0' * 12, counter=0):
        self.g = chacha20_blocks(key, nonce, counter); self.buf = b''
    def process(self, data):
        while len(self.buf) < len(data): self.buf += next(self.g)
        out = bytes(a ^ b for a, b in zip(data, self.buf)); self.buf = self.buf[len(data):]
        return out

def main():
    ip, port, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    s = socket.create_connection((ip, port), timeout=5)
    mine = os.urandom(16)
    s.sendall(b'KMB1 ' + mine.hex().encode() + b'\n')
    buf = b''
    while b'\n' not in buf: buf += s.recv(4096)
    line, rest = buf.split(b'\n', 1)
    assert line.startswith(b'KMB1 '), line
    server = bytes.fromhex(line[5:].decode())
    master = hashlib.sha256(pw.encode() + server + mine).digest()
    send = Cipher(hashlib.sha256(b'c2s' + master).digest())
    recv = Cipher(hashlib.sha256(b's2c' + master).digest())
    def tx(o): s.sendall(send.process((json.dumps(o, ensure_ascii=False) + '\n').encode()))
    tx({'t': 'hello', 'magic': 'kmbridge', 'os': 'windows', 'name': 'TEST-PC', 'mons': [[0, 0, 2560, 1440]]})
    plain = recv.process(rest); got = []
    deadline = time.time() + (9 if sys.argv[4:5] == ['listen'] else 3)
    while time.time() < deadline:
        while b'\n' in plain:
            l, plain = plain.split(b'\n', 1); m = json.loads(l); got.append(m); print('RECV', m)
            if m.get('t') == 'hello':
                tx({'t': 'clip', 'text': '測試剪貼簿 ✓'})
                if len(sys.argv) > 4 and sys.argv[4] == 'script':
                    # 模擬 Windows 控制 Ubuntu：進入、移動、捲動、按 a、離開
                    tx({'t': 'enter', 'x': 100, 'y': 100})
                    for i in range(20): tx({'t': 'move', 'x': 100 + i * 10, 'y': 100 + i * 5})
                    tx({'t': 'wheel', 'x': 0, 'y': -120})
                    tx({'t': 'key', 'c': 30, 'd': 1}); tx({'t': 'key', 'c': 30, 'd': 1}); tx({'t': 'key', 'c': 30, 'd': 0})
                    tx({'t': 'btn', 'b': 1, 'd': 1})
                    tx({'t': 'leave'})
                    deadline = time.time() + 2
        try:
            d = s.recv(65536)
            if not d: print('CLOSED by server'); break
            plain += recv.process(d)
        except socket.timeout: break
    print('OK' if any(m.get('t') == 'hello' for m in got) else 'FAIL')

if __name__ == '__main__':
    if sys.argv[1:2] == ['selftest']:
        # RFC 8439 2.4.2
        key = bytes(range(32)); nonce = bytes.fromhex('000000000000004a00000000')
        pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        ct = Cipher(key, nonce, 1).process(pt)
        print(ct[:16].hex(), ct[-4:].hex())
    else:
        main()
