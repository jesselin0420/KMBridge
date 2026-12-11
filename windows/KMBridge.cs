// KMBridge 鍵鼠共用 (Windows)
//
// 同一個區網裡的兩台電腦（這台 Windows 和另一台 Windows 或 Ubuntu）共用鍵盤滑鼠：
//   - 哪一台的滑鼠移到「對方那一邊」的螢幕邊緣，就變成控制另一台；移回來就還回去（兩台都能當主控）
//   - 剪貼簿自動同步：文字、圖片、檔案
//   - Ctrl+Alt+Esc：控制對方時，緊急收回控制權
//
// 連線：一台「等對方連過來」（設定裡不填 IP），另一台填它的 IP 連過去（連接埠預設 24860）；
// 只接受區網位址，連線內容用密碼加密。
// 協定和 Ubuntu 端 net.js 開頭的說明完全一樣。
//
// 編譯：build.bat（用 Windows 內建的 .NET Framework 4 編譯器，C# 5）

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace KMBridge
{
    static class Program
    {
        public const string Title = "KMBridge 鍵鼠共用";

        [STAThread]
        static void Main()
        {
            bool created;
            using (var mutex = new Mutex(true, "KMBridge_SingleInstance_jesselin0420", out created))
            {
                if (!created)
                {
                    MessageBox.Show("鍵鼠共用已經在執行了（右下角的滑鼠圖示）。", Title);
                    return;
                }
                Native.EnableDpiAwareness();
                Native.RestoreCursors();   // 上次如果異常結束，游標可能還是隱藏的
                AppDomain.CurrentDomain.UnhandledException += delegate { Native.RestoreCursors(); };
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e)
                {
                    Native.RestoreCursors();
                    MessageBox.Show("發生錯誤：" + e.Exception.Message, Title);
                };
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                try
                {
                    Application.Run(new App());
                }
                finally
                {
                    Native.RestoreCursors();
                }
            }
        }
    }

    // ───────────────────────── 設定（HKCU\Software\KMBridge） ─────────────────────────
    class Config
    {
        const string KeyPath = @"Software\KMBridge";
        const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string RunValueName = "KMBridge";

        public bool Enabled = true;
        public string Host = "";
        public string Password = "";
        public int Port = 24860;
        public string Side = "left";   // 另一台的螢幕在這台的哪一邊

        // Host 空白＝等對方連過來
        public bool Listen { get { return string.IsNullOrEmpty(Host); } }
        public bool Clipboard = true;
        public double Speed = 1.0;

        public static readonly string[] Sides = { "left", "right", "top", "bottom" };
        public static readonly string[] SideLabels = { "左邊", "右邊", "上面", "下面" };

        public static string SideLabel(string side)
        {
            int i = Array.IndexOf(Sides, side);
            return i >= 0 ? SideLabels[i] : side;
        }

        public Config Clone() { return (Config)MemberwiseClone(); }

        public static Config Load()
        {
            var c = new Config();
            using (var k = Registry.CurrentUser.OpenSubKey(KeyPath))
            {
                if (k == null) return c;
                c.Enabled = (k.GetValue("Enabled", 1) as int? ?? 1) != 0;
                c.Host = (k.GetValue("Host", "") as string ?? "").Trim();
                c.Password = k.GetValue("Password", "") as string ?? "";
                c.Port = k.GetValue("Port", 24860) as int? ?? 24860;
                if (c.Port < 1024 || c.Port > 65535) c.Port = 24860;
                c.Side = k.GetValue("Side", "left") as string ?? "left";
                if (Array.IndexOf(Sides, c.Side) < 0) c.Side = "left";
                c.Clipboard = (k.GetValue("Clipboard", 1) as int? ?? 1) != 0;
                double sp;
                if (double.TryParse(k.GetValue("Speed", "1") as string ?? "1", NumberStyles.Float, CultureInfo.InvariantCulture, out sp))
                    c.Speed = Math.Min(Math.Max(sp, 0.3), 4.0);
            }
            return c;
        }

        public void Save()
        {
            using (var k = Registry.CurrentUser.CreateSubKey(KeyPath))
            {
                k.SetValue("Enabled", Enabled ? 1 : 0, RegistryValueKind.DWord);
                k.SetValue("Host", Host);
                k.SetValue("Password", Password);
                k.SetValue("Port", Port, RegistryValueKind.DWord);
                k.SetValue("Side", Side);
                k.SetValue("Clipboard", Clipboard ? 1 : 0, RegistryValueKind.DWord);
                k.SetValue("Speed", Speed.ToString("0.0", CultureInfo.InvariantCulture));
            }
        }

        public static bool AutoStart
        {
            get
            {
                using (var k = Registry.CurrentUser.OpenSubKey(RunKeyPath))
                    return k != null && k.GetValue(RunValueName) != null;
            }
            set
            {
                using (var k = Registry.CurrentUser.CreateSubKey(RunKeyPath))
                {
                    if (value) k.SetValue(RunValueName, "\"" + Application.ExecutablePath + "\"");
                    else k.DeleteValue(RunValueName, false);
                }
            }
        }
    }

    // ───────────────────────── 加密（RFC 8439 ChaCha20，nonce 全 0） ─────────────────────────
    class ChaCha20
    {
        readonly uint[] s = new uint[16];
        readonly uint[] x = new uint[16];
        readonly byte[] ks = new byte[64];
        int pos = 64;

        public ChaCha20(byte[] key)
        {
            s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
            for (int i = 0; i < 8; i++)
                s[4 + i] = (uint)(key[i * 4] | key[i * 4 + 1] << 8 | key[i * 4 + 2] << 16 | key[i * 4 + 3] << 24);
        }

        static uint Rotl(uint v, int n) { return (v << n) | (v >> (32 - n)); }

        void QR(int a, int b, int c, int d)
        {
            x[a] += x[b]; x[d] = Rotl(x[d] ^ x[a], 16);
            x[c] += x[d]; x[b] = Rotl(x[b] ^ x[c], 12);
            x[a] += x[b]; x[d] = Rotl(x[d] ^ x[a], 8);
            x[c] += x[d]; x[b] = Rotl(x[b] ^ x[c], 7);
        }

        void Block()
        {
            Array.Copy(s, x, 16);
            for (int i = 0; i < 10; i++)
            {
                QR(0, 4, 8, 12); QR(1, 5, 9, 13); QR(2, 6, 10, 14); QR(3, 7, 11, 15);
                QR(0, 5, 10, 15); QR(1, 6, 11, 12); QR(2, 7, 8, 13); QR(3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++)
            {
                uint v = x[i] + s[i];
                ks[i * 4] = (byte)v; ks[i * 4 + 1] = (byte)(v >> 8);
                ks[i * 4 + 2] = (byte)(v >> 16); ks[i * 4 + 3] = (byte)(v >> 24);
            }
            s[12]++;
            pos = 0;
        }

        public byte[] Process(byte[] data, int offset, int count)
        {
            var o = new byte[count];
            for (int i = 0; i < count; i++)
            {
                if (pos == 64) Block();
                o[i] = (byte)(data[offset + i] ^ ks[pos++]);
            }
            return o;
        }

        public static byte[] Sha256(params byte[][] parts)
        {
            var all = new MemoryStream();
            foreach (var p in parts) all.Write(p, 0, p.Length);
            using (var h = SHA256.Create()) return h.ComputeHash(all.ToArray());
        }
    }

    // ───────────────────────── 一條連線 ─────────────────────────
    interface ILinkHandler
    {
        Dictionary<string, object> GetHello();
        void OnReady(Link link, Dictionary<string, object> hello);
        void OnMessage(Link link, Dictionary<string, object> msg);
    }

    class Link
    {
        const int MaxPending = 8 * 1024 * 1024;
        readonly TcpClient client;
        readonly NetworkStream ns;
        readonly string password;
        readonly BlockingCollection<byte[]> queue = new BlockingCollection<byte[]>();
        readonly object sendLock = new object();
        readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 16 };
        ChaCha20 sendCipher, recvCipher;
        int pending;
        volatile bool closed;
        public volatile bool Ready;
        readonly bool isServer;

        public Link(TcpClient c, string pw, bool server)
        {
            client = c;
            password = pw;
            isServer = server;
            client.NoDelay = true;
            ns = client.GetStream();
            ns.ReadTimeout = 8000;   // 兩邊每 2 秒都會送 ping，8 秒沒消息就算斷線
        }

        // 在呼叫的執行緒上跑到斷線為止，回傳原因：bad-password / not-kmbridge / timeout / closed
        public string Run(ILinkHandler h)
        {
            var sender = new Thread(SendLoop) { IsBackground = true, Name = "KMBridge send" };
            sender.Start();
            try
            {
                var myNonce = new byte[16];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(myNonce);
                Enqueue(Encoding.ASCII.GetBytes("KMB1 " + Hex(myNonce) + "\n"));

                // 1. 對方的明文亂數
                var buf = new byte[65536];
                var head = new MemoryStream();
                int nl = -1, n = 0;
                while (nl < 0)
                {
                    n = ns.Read(buf, 0, buf.Length);
                    if (n <= 0) return "closed";
                    int before = (int)head.Length;
                    head.Write(buf, 0, n);
                    var hb = head.GetBuffer();
                    for (int i = before; i < head.Length; i++) if (hb[i] == 10) { nl = i; break; }
                    if (nl < 0 && head.Length > 256) return "not-kmbridge";
                }
                var headBytes = head.ToArray();
                string line = Encoding.ASCII.GetString(headBytes, 0, nl).Trim();
                if (!line.StartsWith("KMB1 ") || line.Length != 37) return "not-kmbridge";
                byte[] peerNonce;
                try { peerNonce = Unhex(line.Substring(5)); }
                catch (FormatException) { return "not-kmbridge"; }

                // 2. 金鑰（等人連過來的是 server：s2c 是 server 送的，c2s 是 client 送的）
                var master = isServer
                    ? ChaCha20.Sha256(Encoding.UTF8.GetBytes(password), myNonce, peerNonce)
                    : ChaCha20.Sha256(Encoding.UTF8.GetBytes(password), peerNonce, myNonce);
                var sendKey = ChaCha20.Sha256(Encoding.ASCII.GetBytes(isServer ? "s2c" : "c2s"), master);
                var recvKey = ChaCha20.Sha256(Encoding.ASCII.GetBytes(isServer ? "c2s" : "s2c"), master);
                lock (sendLock)
                {
                    sendCipher = new ChaCha20(sendKey);
                    recvCipher = new ChaCha20(recvKey);
                }
                Send(h.GetHello());

                // 3. 加密的 JSON 行
                var lineBuf = new MemoryStream();
                bool first = true;
                byte[] chunk = recvCipher.Process(headBytes, nl + 1, headBytes.Length - nl - 1);
                for (;;)
                {
                    if (chunk.Length > 0 && first)
                    {
                        first = false;
                        if (chunk[0] != (byte)'{') return "bad-password";
                    }
                    int start = 0;
                    for (int i = 0; i < chunk.Length; i++)
                    {
                        if (chunk[i] != 10) continue;
                        lineBuf.Write(chunk, start, i - start);
                        start = i + 1;
                        string text = Encoding.UTF8.GetString(lineBuf.GetBuffer(), 0, (int)lineBuf.Length);
                        lineBuf.SetLength(0);
                        Dictionary<string, object> msg = null;
                        try { lock (json) msg = json.DeserializeObject(text) as Dictionary<string, object>; }
                        catch (Exception) { }
                        if (!Ready)
                        {
                            if (msg == null || Str(msg, "t") != "hello" || Str(msg, "magic") != "kmbridge")
                                return "bad-password";
                            Ready = true;
                            h.OnReady(this, msg);
                        }
                        else if (msg != null && Str(msg, "t") != "ping")
                        {
                            h.OnMessage(this, msg);
                        }
                        if (closed) return "closed";
                    }
                    lineBuf.Write(chunk, start, chunk.Length - start);
                    if (lineBuf.Length > (Ready ? 4 * 1024 * 1024 : 65536)) return Ready ? "closed" : "bad-password";

                    n = ns.Read(buf, 0, buf.Length);
                    if (n <= 0) { Log.Write("link: peer closed the connection (EOF)"); return "closed"; }
                    chunk = recvCipher.Process(buf, 0, n);
                }
            }
            catch (IOException e)
            {
                var se = e.InnerException as SocketException;
                Log.Write("link: read failed: " + (se != null ? se.SocketErrorCode + " " : "") + e.Message);
                return se != null && se.SocketErrorCode == SocketError.TimedOut ? "timeout" : "closed";
            }
            catch (ObjectDisposedException) { Log.Write("link: socket closed locally"); return "closed"; }
            catch (SocketException e) { Log.Write("link: socket error: " + e.SocketErrorCode + " " + e.Message); return "closed"; }
            finally
            {
                Close();
            }
        }

        // 還沒送出去的位元組（傳檔案時用來控制速度）
        public int Pending { get { return Thread.VolatileRead(ref pending); } }
        public bool Closed { get { return closed; } }

        public void Send(Dictionary<string, object> msg)
        {
            string text;
            lock (json) text = json.Serialize(msg);
            SendJson(text);
        }

        public void SendJson(string text)
        {
            if (closed) return;
            var plain = Encoding.UTF8.GetBytes(text + "\n");
            lock (sendLock)
            {
                if (sendCipher == null) return;
                Enqueue(sendCipher.Process(plain, 0, plain.Length));
            }
        }

        void Enqueue(byte[] data)
        {
            if (Interlocked.Add(ref pending, data.Length) > MaxPending) { Close(); return; }
            try { queue.Add(data); }
            catch (InvalidOperationException) { }
        }

        void SendLoop()
        {
            try
            {
                for (;;)
                {
                    byte[] data;
                    if (!queue.TryTake(out data, 2000))
                    {
                        if (queue.IsAddingCompleted) return;
                        if (Ready) SendJson("{\"t\":\"ping\"}");
                        continue;
                    }
                    Interlocked.Add(ref pending, -data.Length);
                    ns.Write(data, 0, data.Length);
                }
            }
            catch (Exception e)
            {
                var se = e.InnerException as SocketException;
                if (!closed) Log.Write("link: send failed: " + (se != null ? se.SocketErrorCode + " " : "") + e.Message);
                Close();
            }
        }

        public void Close()
        {
            if (closed) return;
            closed = true;
            Ready = false;
            try { queue.CompleteAdding(); } catch (Exception) { }
            try { client.Close(); } catch (Exception) { }
        }

        public static string Str(Dictionary<string, object> m, string key)
        {
            object v;
            return m.TryGetValue(key, out v) ? v as string : null;
        }

        public static int Int(Dictionary<string, object> m, string key)
        {
            object v;
            if (!m.TryGetValue(key, out v) || v == null) return 0;
            try { return (int)Math.Round(Convert.ToDouble(v, CultureInfo.InvariantCulture)); }
            catch (Exception) { return 0; }
        }

        static string Hex(byte[] b)
        {
            var sb = new StringBuilder();
            foreach (var x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        static byte[] Unhex(string s)
        {
            var o = new byte[s.Length / 2];
            for (int i = 0; i < o.Length; i++)
                o[i] = byte.Parse(s.Substring(i * 2, 2), NumberStyles.HexNumber);
            return o;
        }

        public static bool IsPrivate(IPAddress a)
        {
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            if (a.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = a.GetAddressBytes();
                return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                       (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
            }
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = a.GetAddressBytes();
                return IPAddress.IsLoopback(a) || a.IsIPv6LinkLocal || (b[0] & 0xfe) == 0xfc;
            }
            return false;
        }
    }

    // ───────────────────────── 螢幕幾何（跟 net.js 一樣） ─────────────────────────
    // side：對方的螢幕在本機的哪一邊；mons：每個螢幕 {x,y,w,h}；回傳的矩形是 {x,y,w,h}
    static class Geo
    {
        public static double[] BBox(List<int[]> mons)
        {
            if (mons == null || mons.Count == 0) return new double[] { 0, 0, 1920, 1080 };
            double x1 = double.MaxValue, y1 = double.MaxValue, x2 = double.MinValue, y2 = double.MinValue;
            foreach (var m in mons)
            {
                x1 = Math.Min(x1, m[0]); y1 = Math.Min(y1, m[1]);
                x2 = Math.Max(x2, m[0] + m[2]); y2 = Math.Max(y2, m[1] + m[3]);
            }
            return new double[] { x1, y1, x2 - x1, y2 - y1 };
        }

        public static void Clamp(List<int[]> mons, ref double x, ref double y)
        {
            if (mons == null || mons.Count == 0) return;
            double bx = x, by = y, best = double.MaxValue;
            foreach (var m in mons)
            {
                double cx = Math.Min(Math.Max(x, m[0]), m[0] + m[2] - 1);
                double cy = Math.Min(Math.Max(y, m[1]), m[1] + m[3] - 1);
                double d = (cx - x) * (cx - x) + (cy - y) * (cy - y);
                if (d == 0) return;
                if (d < best) { best = d; bx = cx; by = cy; }
            }
            x = bx; y = by;
        }

        public static bool AtEdge(string side, double[] b, double x, double y)
        {
            switch (side)
            {
                case "left": return x <= b[0];
                case "top": return y <= b[1];
                case "bottom": return y >= b[1] + b[3] - 1;
                default: return x >= b[0] + b[2] - 1;
            }
        }

        static double Frac(double v, double start, double len)
        {
            return Math.Min(Math.Max((v - start) / Math.Max(len, 1), 0), 0.9999);
        }

        public static void Entry(string side, double[] local, List<int[]> remote, double x, double y, out double rx, out double ry)
        {
            var r = BBox(remote);
            double fy = r[1] + Frac(y, local[1], local[3]) * r[3];
            double fx = r[0] + Frac(x, local[0], local[2]) * r[2];
            switch (side)
            {
                case "left": rx = r[0] + r[2] - 1; ry = fy; break;
                case "top": rx = fx; ry = r[1] + r[3] - 1; break;
                case "bottom": rx = fx; ry = r[1]; break;
                default: rx = r[0]; ry = fy; break;
            }
            Clamp(remote, ref rx, ref ry);
        }

        // 回傳 true＝該回本機了（exitFrac＝沿著邊的比例）；否則 vx, vy 更新成新位置
        public static bool Step(string side, List<int[]> remote, ref double vx, ref double vy, double dx, double dy, out double exitFrac)
        {
            var r = BBox(remote);
            double nx = vx + dx, ny = vy + dy;
            exitFrac = 0;
            switch (side)
            {
                case "left": if (nx > r[0] + r[2] - 1) { exitFrac = Frac(vy, r[1], r[3]); return true; } break;
                case "top": if (ny > r[1] + r[3] - 1) { exitFrac = Frac(vx, r[0], r[2]); return true; } break;
                case "bottom": if (ny < r[1]) { exitFrac = Frac(vx, r[0], r[2]); return true; } break;
                default: if (nx < r[0]) { exitFrac = Frac(vy, r[1], r[3]); return true; } break;
            }
            Clamp(remote, ref nx, ref ny);
            vx = nx; vy = ny;
            return false;
        }

        public static Point ExitPoint(string side, List<int[]> localMons, double f)
        {
            var b = BBox(localMons);
            double x, y;
            switch (side)
            {
                case "left": x = b[0] + 3; y = b[1] + f * b[3]; break;
                case "top": x = b[0] + f * b[2]; y = b[1] + 3; break;
                case "bottom": x = b[0] + f * b[2]; y = b[1] + b[3] - 4; break;
                default: x = b[0] + b[2] - 4; y = b[1] + f * b[3]; break;
            }
            x = Math.Round(x); y = Math.Round(y);
            Clamp(localMons, ref x, ref y);
            return new Point((int)x, (int)y);
        }
    }

    // ───────────────────────── 鍵碼：Windows 掃描碼 ↔ Linux evdev ─────────────────────────
    static class Keymap
    {
        const int VK_PAUSE = 0x13, VK_SNAPSHOT = 0x2C, VK_NUMLOCK = 0x90;
        // { 掃描碼, evdev }；沒有 E0 的 0x01~0x58 兩邊編號一樣
        static readonly int[,] Normal = {
            { 0x59, 117 }, { 0x70, 93 }, { 0x73, 89 }, { 0x79, 92 }, { 0x7B, 94 }, { 0x7D, 124 }, { 0x7E, 121 },
            { 0x64, 183 }, { 0x65, 184 }, { 0x66, 185 }, { 0x67, 186 }, { 0x68, 187 }, { 0x69, 188 },
            { 0x6A, 189 }, { 0x6B, 190 }, { 0x6C, 191 }, { 0x6D, 192 }, { 0x6E, 193 }, { 0x76, 194 },
            { 0xF1, 123 }, { 0xF2, 122 },
        };
        static readonly int[,] Extended = {
            { 0x1C, 96 }, { 0x1D, 97 }, { 0x35, 98 }, { 0x37, 99 }, { 0x38, 100 },
            { 0x47, 102 }, { 0x48, 103 }, { 0x49, 104 }, { 0x4B, 105 }, { 0x4D, 106 }, { 0x4F, 107 },
            { 0x50, 108 }, { 0x51, 109 }, { 0x52, 110 }, { 0x53, 111 },
            { 0x5B, 125 }, { 0x5C, 126 }, { 0x5D, 127 },
            { 0x20, 113 }, { 0x2E, 114 }, { 0x30, 115 }, { 0x22, 164 }, { 0x24, 166 }, { 0x10, 165 }, { 0x19, 163 },
            { 0x5E, 116 }, { 0x5F, 142 }, { 0x6A, 158 }, { 0x69, 159 }, { 0x6C, 155 }, { 0x32, 172 }, { 0x65, 217 },
            { 0x21, 140 }, { 0x6B, 144 }, { 0x67, 173 }, { 0x68, 128 }, { 0x66, 156 },
        };
        static readonly Dictionary<int, int> toEvdev = new Dictionary<int, int>();
        static readonly Dictionary<int, int> toScan = new Dictionary<int, int>();   // evdev → 掃描碼（E0 的加 0x100）

        static Keymap()
        {
            for (int i = 1; i <= 0x58; i++) { toEvdev[i] = i; toScan[i] = i; }
            for (int i = 0; i < Normal.GetLength(0); i++) { toEvdev[Normal[i, 0]] = Normal[i, 1]; toScan[Normal[i, 1]] = Normal[i, 0]; }
            for (int i = 0; i < Extended.GetLength(0); i++)
            {
                toEvdev[0x100 | Extended[i, 0]] = Extended[i, 1];
                toScan[Extended[i, 1]] = 0x100 | Extended[i, 0];
            }
        }

        public static int ToEvdev(int scan, bool extended, int vk)
        {
            if (vk == VK_NUMLOCK) return 69;
            if (vk == VK_PAUSE) return 119;
            if (vk == VK_SNAPSHOT) return 99;
            if (scan == 0x36) return 54;   // 右 Shift：低階鍵盤攔截給的是帶延伸旗標的 0x36
            int code;
            return toEvdev.TryGetValue((extended ? 0x100 : 0) | (scan & 0xFF), out code) ? code : 0;
        }

        // 送出按鍵：大部分用掃描碼（跟鍵盤配置無關，按哪個位置就是哪個鍵）
        public static void Inject(int evdev, bool down)
        {
            switch (evdev)
            {
                case 69: Native.SendKeyVk(VK_NUMLOCK, 0x45, true, down); return;
                case 119: Native.SendKeyVk(VK_PAUSE, 0x45, false, down); return;
                case 99: Native.SendKeyVk(VK_SNAPSHOT, 0x37, true, down); return;
            }
            int sc;
            if (toScan.TryGetValue(evdev, out sc)) Native.SendKeyScan(sc & 0xFF, (sc & 0x100) != 0, down);
        }
    }

    // ───────────────────────── Windows API ─────────────────────────
    // ───────────────────────── 記錄檔（%LOCALAPPDATA%\KMBridge\kmbridge.log） ─────────────────────────
    static class Log
    {
        static readonly object gate = new object();
        public static readonly string Path = System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KMBridge", "kmbridge.log");

        public static void Write(string msg)
        {
            try
            {
                lock (gate)
                {
                    Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path));
                    var fi = new FileInfo(Path);
                    if (fi.Exists && fi.Length > 1024 * 1024)
                    {
                        File.Delete(Path + ".old");
                        File.Move(Path, Path + ".old");
                    }
                    File.AppendAllText(Path, DateTime.Now.ToString("MM-dd HH:mm:ss.fff") + "  " + msg + "\r\n", Encoding.UTF8);
                }
            }
            catch (Exception) { }
        }

        public static string Mons(List<int[]> mons)
        {
            if (mons == null) return "[]";
            var parts = new List<string>();
            foreach (var m in mons) parts.Add("[" + m[0] + "," + m[1] + "," + m[2] + "," + m[3] + "]");
            return "[" + string.Join(",", parts.ToArray()) + "]";
        }

        public static void Open()
        {
            Write("open log");
            try { System.Diagnostics.Process.Start("notepad.exe", "\"" + Path + "\""); }
            catch (Exception) { }
        }
    }

    static class Native
    {
        public const int WH_KEYBOARD_LL = 13, WH_MOUSE_LL = 14;
        public const int WM_MOUSEMOVE = 0x200, WM_LBUTTONDOWN = 0x201, WM_LBUTTONUP = 0x202,
            WM_RBUTTONDOWN = 0x204, WM_RBUTTONUP = 0x205, WM_MBUTTONDOWN = 0x207, WM_MBUTTONUP = 0x208,
            WM_MOUSEWHEEL = 0x20A, WM_XBUTTONDOWN = 0x20B, WM_XBUTTONUP = 0x20C, WM_MOUSEHWHEEL = 0x20E;
        public const int WM_CLIPBOARDUPDATE = 0x031D;
        public static readonly IntPtr Magic = new IntPtr(0x4B4D4252);   // 自己送出的輸入做記號

        public delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT { public int X, Y; }

        [StructLayout(LayoutKind.Sequential)]
        public struct MSLLHOOKSTRUCT { public POINT pt; public uint mouseData, flags, time; public IntPtr dwExtraInfo; }

        [StructLayout(LayoutKind.Sequential)]
        public struct KBDLLHOOKSTRUCT { public uint vkCode, scanCode, flags, time; public IntPtr dwExtraInfo; }

        [StructLayout(LayoutKind.Sequential)]
        struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }

        [StructLayout(LayoutKind.Sequential)]
        struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }

        [StructLayout(LayoutKind.Explicit)]
        struct InputUnion { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }

        [StructLayout(LayoutKind.Sequential)]
        struct INPUT { public uint type; public InputUnion u; }

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr SetWindowsHookEx(int idHook, HookProc fn, IntPtr hMod, uint threadId);
        [DllImport("user32.dll")] public static extern bool UnhookWindowsHookEx(IntPtr hhk);
        [DllImport("user32.dll")] public static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);
        [DllImport("kernel32.dll")] public static extern IntPtr GetModuleHandle(string name);
        [DllImport("user32.dll")] static extern uint SendInput(uint n, INPUT[] inputs, int size);
        [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
        [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
        [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int vk);
        [DllImport("user32.dll")] public static extern bool AddClipboardFormatListener(IntPtr hwnd);
        [DllImport("user32.dll")] public static extern bool RemoveClipboardFormatListener(IntPtr hwnd);
        [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr h);
        [DllImport("user32.dll")] static extern IntPtr CreateCursor(IntPtr hInst, int x, int y, int w, int h, byte[] and, byte[] xor);
        [DllImport("user32.dll")] static extern IntPtr CopyIcon(IntPtr h);
        [DllImport("user32.dll")] static extern bool SetSystemCursor(IntPtr h, uint id);
        [DllImport("user32.dll")] static extern bool DestroyCursor(IntPtr h);
        [DllImport("user32.dll")] static extern bool SystemParametersInfo(uint action, uint param, IntPtr pv, uint ini);
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr ctx);
        [DllImport("user32.dll")] static extern bool SetProcessDPIAware();

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT { public int Left, Top, Right, Bottom; }

        delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdc, ref RECT rc, IntPtr data);
        [DllImport("user32.dll")] static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr clip, MonitorEnumProc proc, IntPtr data);

        // 所有螢幕的實際像素範圍（x, y, 寬, 高），主螢幕不一定在第一個
        public static List<int[]> Monitors()
        {
            var list = new List<int[]>();
            MonitorEnumProc proc = delegate(IntPtr h, IntPtr hdc, ref RECT r, IntPtr d)
            {
                if (r.Right > r.Left && r.Bottom > r.Top)
                    list.Add(new[] { r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top });
                return true;
            };
            try { EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, proc, IntPtr.Zero); }
            catch (Exception) { }
            GC.KeepAlive(proc);
            return list;
        }

        public static void EnableDpiAwareness()
        {
            // 用實際像素座標，多螢幕、不同縮放比例時游標位置才會對
            try { if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return; }
            catch (EntryPointNotFoundException) { }
            try { SetProcessDPIAware(); } catch (EntryPointNotFoundException) { }
        }

        // ── 控制對方時把游標藏起來（換成透明游標，還原時重新載入使用者的游標配置） ──
        static readonly uint[] CursorIds = { 32512, 32513, 32514, 32515, 32516, 32642, 32643, 32644, 32645, 32646, 32648, 32649, 32650, 32651 };
        static bool cursorsHidden;

        // force：Windows 可能自己把游標載回來了，就算記得已經藏過也再藏一次
        public static void HideCursors(bool force = false)
        {
            if (cursorsHidden && !force) return;
            var and = new byte[128];
            for (int i = 0; i < and.Length; i++) and[i] = 0xFF;
            IntPtr blank = CreateCursor(IntPtr.Zero, 0, 0, 32, 32, and, new byte[128]);
            if (blank == IntPtr.Zero) return;
            foreach (var id in CursorIds) SetSystemCursor(CopyIcon(blank), id);
            DestroyCursor(blank);
            cursorsHidden = true;
        }

        public static void RestoreCursors()
        {
            SystemParametersInfo(0x57 /* SPI_SETCURSORS */, 0, IntPtr.Zero, 0);
            cursorsHidden = false;
        }

        // ── 模擬輸入 ──
        static void Send(INPUT inp)
        {
            SendInput(1, new[] { inp }, Marshal.SizeOf(typeof(INPUT)));
        }

        static void Mouse(uint flags, int dx, int dy, uint data)
        {
            var inp = new INPUT { type = 0 };
            inp.u.mi = new MOUSEINPUT { dx = dx, dy = dy, mouseData = data, dwFlags = flags, dwExtraInfo = Magic };
            Send(inp);
        }

        public static void MoveTo(int x, int y)
        {
            var vs = SystemInformation.VirtualScreen;
            x = Math.Min(Math.Max(x, vs.Left), vs.Right - 1);
            y = Math.Min(Math.Max(y, vs.Top), vs.Bottom - 1);
            int nx = (int)Math.Round((x - vs.Left) * 65535.0 / Math.Max(vs.Width - 1, 1));
            int ny = (int)Math.Round((y - vs.Top) * 65535.0 / Math.Max(vs.Height - 1, 1));
            Mouse(0x0001 | 0x8000 | 0x4000 /* MOVE | ABSOLUTE | VIRTUALDESK */, nx, ny, 0);
        }

        public static void Button(int b, bool down)
        {
            switch (b)
            {
                case 1: Mouse(down ? 0x0002u : 0x0004u, 0, 0, 0); break;
                case 2: Mouse(down ? 0x0008u : 0x0010u, 0, 0, 0); break;
                case 3: Mouse(down ? 0x0020u : 0x0040u, 0, 0, 0); break;
                case 4: Mouse(down ? 0x0080u : 0x0100u, 0, 0, 1); break;
                case 5: Mouse(down ? 0x0080u : 0x0100u, 0, 0, 2); break;
            }
        }

        public static void Wheel(int x, int y)
        {
            if (y != 0) Mouse(0x0800, 0, 0, unchecked((uint)y));
            if (x != 0) Mouse(0x1000, 0, 0, unchecked((uint)x));
        }

        public static void SendKeyScan(int scan, bool extended, bool down)
        {
            var inp = new INPUT { type = 1 };
            uint flags = 0x0008;   // KEYEVENTF_SCANCODE
            if (extended) flags |= 0x0001;
            if (!down) flags |= 0x0002;
            inp.u.ki = new KEYBDINPUT { wScan = (ushort)scan, dwFlags = flags, dwExtraInfo = Magic };
            Send(inp);
        }

        public static void SendKeyVk(int vk, int scan, bool extended, bool down)
        {
            var inp = new INPUT { type = 1 };
            uint flags = 0;
            if (extended) flags |= 0x0001;
            if (!down) flags |= 0x0002;
            inp.u.ki = new KEYBDINPUT { wVk = (ushort)vk, wScan = (ushort)scan, dwFlags = flags, dwExtraInfo = Magic };
            Send(inp);
        }
    }

    // 監聽剪貼簿變化用的隱藏視窗
    class ClipWatcher : NativeWindow, IDisposable
    {
        public event Action Changed;

        public ClipWatcher()
        {
            CreateHandle(new CreateParams { Parent = new IntPtr(-3) /* HWND_MESSAGE */ });
            Native.AddClipboardFormatListener(Handle);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == Native.WM_CLIPBOARDUPDATE && Changed != null) Changed();
            base.WndProc(ref m);
        }

        public void Dispose()
        {
            Native.RemoveClipboardFormatListener(Handle);
            DestroyHandle();
        }
    }

    // ───────────────────────── 剪貼簿的圖片和檔案（協定在 net.js 開頭） ─────────────────────────
    // 送：背景執行緒一小塊一小塊讀檔送出；連線上還有很多沒送出去的資料時先等，滑鼠鍵盤才不會被塞住
    // 收：寫到 %LOCALAPPDATA%\KMBridge\recv\<id>\，收完才放進剪貼簿；上一次收的會刪掉
    static class Xfer
    {
        public const long MaxImage = 50L * 1024 * 1024, MaxFiles = 500L * 1024 * 1024;
        public const int MaxEntries = 5000, Chunk = 48 * 1024, PendingLimit = 256 * 1024;

        public class Entry { public string P; public long N; public bool Dir; public string Source; }

        class LimitException : Exception { public LimitException(string m) : base(m) { } }

        public static string RecvRoot
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KMBridge", "recv"); }
        }

        public static string NewId() { return Guid.NewGuid().ToString("N").Substring(0, 16); }

        // 列出要送的：資料夾往下全部列出（資料夾排在內容前面）。error：too-big / too-many / read-failed / empty
        public static List<Entry> ListFiles(IList<string> paths, out long total, out string error)
        {
            var list = new List<Entry>();
            total = 0;
            error = null;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var path in paths)
                {
                    string full = path.TrimEnd('\\', '/');
                    string name = Path.GetFileName(full);
                    if (string.IsNullOrEmpty(name)) continue;   // 整個磁碟機不送
                    string unique = name;
                    for (int i = 2; seen.Contains(unique); i++) unique = name + " (" + i + ")";
                    seen.Add(unique);
                    Walk(full, unique, list, ref total);
                }
            }
            catch (LimitException e) { error = e.Message; return null; }
            catch (Exception) { error = "read-failed"; return null; }
            if (list.Count == 0) { error = "empty"; return null; }
            return list;
        }

        static void Walk(string full, string rel, List<Entry> list, ref long total)
        {
            if (list.Count >= MaxEntries) throw new LimitException("too-many");
            if (Directory.Exists(full))
            {
                list.Add(new Entry { P = rel, Dir = true });
                var names = new List<string>();
                foreach (var e in Directory.GetFileSystemEntries(full)) names.Add(Path.GetFileName(e));
                names.Sort(StringComparer.Ordinal);
                foreach (var n in names) Walk(Path.Combine(full, n), rel + "/" + n, list, ref total);
            }
            else if (File.Exists(full))
            {
                long n = new FileInfo(full).Length;
                total += n;
                if (total > MaxFiles) throw new LimitException("too-big");
                list.Add(new Entry { P = rel, N = n, Source = full });
            }
        }

        static readonly HashSet<string> Reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        };

        // 對方給的檔名（路徑的一段）：Windows 不能用的字元換成 _；不能跳出接收資料夾
        public static string SafePart(string part)
        {
            if (string.IsNullOrEmpty(part) || part == "." || part == ".." || part.Length > 255) return null;
            var sb = new StringBuilder();
            foreach (char ch in part) sb.Append(ch < 32 || "<>:\"|?*\\/".IndexOf(ch) >= 0 ? '_' : ch);
            string s = sb.ToString().TrimEnd(' ', '.');
            if (s.Length == 0) s = "_";
            if (Reserved.Contains(s.Split('.')[0])) s = "_" + s;
            return s;
        }

        public static void Delete(string dir)
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
            catch (Exception) { }
        }

        // 接收資料夾裡除了 keepId 以外的都刪掉（上一次收的）
        public static void CleanRecv(string keepId)
        {
            try
            {
                foreach (var d in Directory.GetDirectories(RecvRoot))
                    if (!string.Equals(Path.GetFileName(d), keepId, StringComparison.OrdinalIgnoreCase)) Delete(d);
            }
            catch (Exception) { }
        }

        // 圖片的簡單指紋：自己放進剪貼簿的圖片，剪貼簿變了的通知回來時不要再送回去
        public static string ImageSig(byte[] a)
        {
            uint h = 2166136261;
            int step = Math.Max(1, a.Length / 4096);
            for (int i = 0; i < a.Length; i += step) h = unchecked((h ^ a[i]) * 16777619);
            return "i:" + a.Length + ":" + h;
        }

        public static long Long(Dictionary<string, object> m, string key)
        {
            object v;
            if (!m.TryGetValue(key, out v) || v == null) return -1;
            try
            {
                double d = Convert.ToDouble(v, CultureInfo.InvariantCulture);
                return d >= 0 && d <= 1e15 && Math.Floor(d) == d ? (long)d : -1;
            }
            catch (Exception) { return -1; }
        }
    }

    class XferOut
    {
        public readonly string Id = Xfer.NewId();
        public readonly long Total;
        readonly Link link;
        readonly string kind;
        readonly List<Xfer.Entry> entries;
        readonly byte[] data;
        volatile bool cancelled;

        // kind：image（data 是 PNG）或 files（entries 是 Xfer.ListFiles 的結果）
        public XferOut(Link l, string kind, List<Xfer.Entry> entries, byte[] data, long total)
        {
            link = l;
            this.kind = kind;
            this.entries = entries;
            this.data = data;
            Total = total;
            new Thread(Run) { IsBackground = true, Name = "KMBridge send files" }.Start();
        }

        public void Cancel() { cancelled = true; }

        void Run()
        {
            bool ok = false;
            try
            {
                var files = new List<Dictionary<string, object>>();
                foreach (var e in entries)
                    files.Add(e.Dir ? new Dictionary<string, object> { { "p", e.P }, { "dir", 1 } }
                                    : new Dictionary<string, object> { { "p", e.P }, { "n", e.N } });
                link.Send(new Dictionary<string, object> { { "t", "xstart" }, { "id", Id }, { "kind", kind }, { "files", files } });
                if (data != null)
                {
                    for (int off = 0; off < data.Length; off += Xfer.Chunk)
                    {
                        if (!Wait()) return;
                        SendChunk(data, off, Math.Min(Xfer.Chunk, data.Length - off));
                    }
                }
                else
                {
                    var buf = new byte[Xfer.Chunk];
                    foreach (var e in entries)
                    {
                        if (e.Dir || e.N == 0) continue;
                        using (var fs = new FileStream(e.Source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            long left = e.N;
                            while (left > 0)
                            {
                                if (!Wait()) return;
                                int n = fs.Read(buf, 0, (int)Math.Min(buf.Length, left));
                                if (n <= 0) return;   // 檔案在送的時候變小了
                                SendChunk(buf, 0, n);
                                left -= n;
                            }
                        }
                    }
                }
                ok = true;
            }
            catch (Exception) { }
            finally
            {
                if (!link.Closed) link.SendJson("{\"t\":\"" + (ok ? "xend" : "xcancel") + "\",\"id\":\"" + Id + "\"}");
                Log.Write("sent " + kind + " " + (ok ? "ok" : "cancelled") + " (" + Total + " bytes)");
            }
        }

        bool Wait()
        {
            while (link.Pending > Xfer.PendingLimit)
            {
                if (cancelled || link.Closed) return false;
                Thread.Sleep(5);
            }
            return !cancelled && !link.Closed;
        }

        void SendChunk(byte[] b, int off, int n)
        {
            link.SendJson("{\"t\":\"xdata\",\"id\":\"" + Id + "\",\"d\":\"" + Convert.ToBase64String(b, off, n) + "\"}");
        }
    }

    class XferIn
    {
        public readonly string Id, Kind, Dir;
        public readonly long Total;
        public readonly DateTime Started = DateTime.UtcNow;
        public readonly int Count;
        readonly List<Xfer.Entry> entries = new List<Xfer.Entry>();   // P：接收資料夾裡的相對路徑（\ 分隔）
        int fi = -1;
        FileStream outS;
        long left;

        // 檢查不過就丟例外（呼叫的人當作沒收到）
        public XferIn(Dictionary<string, object> msg)
        {
            Id = Link.Str(msg, "id");
            Kind = Link.Str(msg, "kind");
            if (Id == null || Id.Length < 1 || Id.Length > 40) throw new InvalidDataException("bad id");
            foreach (char ch in Id) if (!(ch < 128 && char.IsLetterOrDigit(ch))) throw new InvalidDataException("bad id");
            if (Kind != "image" && Kind != "files") throw new InvalidDataException("bad kind");
            object fo;
            var files = msg.TryGetValue("files", out fo) ? fo as object[] : null;
            if (files == null || files.Length == 0 || files.Length > Xfer.MaxEntries) throw new InvalidDataException("bad files");
            var dirs = new HashSet<string>(StringComparer.Ordinal);
            long total = 0;
            foreach (var o in files)
            {
                var f = o as Dictionary<string, object>;
                string p = f == null ? null : Link.Str(f, "p");
                if (p == null || p.Length > 4096) throw new InvalidDataException("bad path");
                var safe = new List<string>();
                foreach (var part in p.Split('/'))
                {
                    string s = Xfer.SafePart(part);
                    if (s == null) throw new InvalidDataException("bad path");
                    safe.Add(s);
                }
                int slash = p.LastIndexOf('/');
                if (slash > 0 && !dirs.Contains(p.Substring(0, slash))) throw new InvalidDataException("parent first");
                var e = new Xfer.Entry { P = string.Join("\\", safe.ToArray()), Dir = Link.Int(f, "dir") != 0 };
                if (e.Dir) dirs.Add(p);
                else
                {
                    e.N = Xfer.Long(f, "n");
                    if (e.N < 0) throw new InvalidDataException("bad size");
                    total += e.N;
                }
                entries.Add(e);
            }
            if (total > (Kind == "image" ? Xfer.MaxImage : Xfer.MaxFiles)) throw new InvalidDataException("too big");
            if (Kind == "image" && (entries.Count != 1 || entries[0].Dir)) throw new InvalidDataException("bad image");
            Total = total;
            Count = entries.FindAll(x => !x.P.Contains("\\")).Count;
            Dir = Path.Combine(Xfer.RecvRoot, Id);
            Xfer.Delete(Dir);
            Directory.CreateDirectory(Dir);
            foreach (var e in entries) if (e.Dir) Directory.CreateDirectory(Path.Combine(Dir, e.P));
            Advance();
        }

        // 換到下一個要寫的檔案（大小 0 的直接建立）
        void Advance()
        {
            for (;;)
            {
                fi++;
                if (fi >= entries.Count) { outS = null; return; }
                var e = entries[fi];
                if (e.Dir) continue;
                var s = new FileStream(Path.Combine(Dir, e.P), FileMode.CreateNew, FileAccess.Write);
                if (e.N == 0) { s.Dispose(); continue; }
                outS = s;
                left = e.N;
                return;
            }
        }

        public void Write(string b64)
        {
            if (b64 == null) throw new InvalidDataException("bad data");
            var data = Convert.FromBase64String(b64);
            int off = 0;
            while (off < data.Length)
            {
                if (outS == null) throw new InvalidDataException("too much data");
                int n = (int)Math.Min(left, data.Length - off);
                outS.Write(data, off, n);
                off += n;
                left -= n;
                if (left == 0) { outS.Dispose(); Advance(); }
            }
        }

        // 收完：回傳最上層的完整路徑（image 時就是那個 PNG）
        public List<string> Finish()
        {
            if (outS != null || fi < entries.Count) throw new InvalidDataException("incomplete");
            var tops = new List<string>();
            foreach (var e in entries) if (!e.P.Contains("\\")) tops.Add(Path.Combine(Dir, e.P));
            return tops;
        }

        public void Abort()
        {
            try { if (outS != null) outS.Dispose(); } catch (Exception) { }
            outS = null;
            Xfer.Delete(Dir);
        }
    }

    // ───────────────────────── 主程式 ─────────────────────────
    class App : ApplicationContext, ILinkHandler
    {
        const int Local = 0, Controlling = 1, Controlled = 2;
        const int MaxClip = 1024 * 1024;

        readonly NotifyIcon tray;
        readonly ToolStripMenuItem statusItem, enabledItem;
        readonly Control ui;   // 用來把工作丟回畫面執行緒
        readonly ClipWatcher clip;
        readonly Native.HookProc mouseProc, keyProc;   // 要留著，不然會被回收
        IntPtr mouseHook, keyHook;
        readonly Icon iconOff, iconOn, iconActive, iconError;
        bool? wasConnected;          // 上次是不是連著（null＝剛啟動，不跳通知）
        string lastPeer = "";
        volatile bool connError;     // 密碼不對、連到不是鍵鼠共用的程式

        volatile Config cfg;
        volatile Link link;
        volatile int mode = Local;
        volatile List<int[]> remoteMons = new List<int[]>();
        volatile string peerName = "";
        volatile string connState = "";
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        volatile bool stopping;
        Thread connector;

        // 本機螢幕（實際像素）
        List<int[]> localMons;

        // 控制對方時（只在畫面執行緒用）
        double vx, vy;
        int sentX, sentY;
        Point park;
        readonly HashSet<int> fwdKeys = new HashSet<int>();
        readonly HashSet<int> fwdButtons = new HashSet<int>();
        long cooldownUntil;

        // 被控制時（只在連線執行緒用）
        readonly HashSet<int> heldKeys = new HashSet<int>();
        readonly HashSet<int> heldButtons = new HashSet<int>();

        string lastClip;
        // 剪貼簿的圖片和檔案
        readonly object xLock = new object();
        XferOut xOut;          // 正在送的
        XferIn xIn;            // 正在收的（連線執行緒）
        // 最後送出或收到的圖片／檔案（避免來回一直送），只在 XDedupMs 內有效：
        // 不然同一個檔案傳過一次後，之後再複製它就永遠不會送了（都在畫面執行緒用）
        string lastXSig;
        int lastXTick;
        const int XDedupMs = 3000;

        bool DupX(string sig)
        {
            if (sig == lastXSig && unchecked(Environment.TickCount - lastXTick) < XDedupMs) return true;
            MarkX(sig);
            return false;
        }

        void MarkX(string sig)
        {
            lastXSig = sig;
            lastXTick = Environment.TickCount;
        }

        public App()
        {
            cfg = Config.Load();
            ui = new Control();
            ui.CreateControl();
            var h = ui.Handle;   // 建立視窗代碼，BeginInvoke 才能用
            RefreshLocalMons();

            iconOff = MakeIcon(Color.FromArgb(150, 150, 150));
            iconOn = MakeIcon(Color.FromArgb(90, 200, 120));
            iconActive = MakeIcon(Color.FromArgb(90, 160, 255));
            iconError = MakeIcon(Color.FromArgb(235, 90, 80));

            var menu = new ContextMenuStrip();
            statusItem = new ToolStripMenuItem("") { Enabled = false };
            menu.Items.Add(statusItem);
            menu.Items.Add(new ToolStripSeparator());
            enabledItem = new ToolStripMenuItem("啟用鍵鼠共用") { Checked = cfg.Enabled };
            enabledItem.Click += delegate
            {
                var c = cfg.Clone();
                c.Enabled = !c.Enabled;
                ApplyConfig(c);
            };
            menu.Items.Add(enabledItem);
            menu.Items.Add("設定…", null, delegate { ShowSettings(); });
            menu.Items.Add("使用說明", null, delegate { ShowHelp(); });
            menu.Items.Add("開啟記錄檔", null, delegate { Log.Open(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("結束", null, delegate { ExitThread(); });

            tray = new NotifyIcon { Icon = iconOff, Text = Program.Title, ContextMenuStrip = menu, Visible = true };
            tray.MouseClick += delegate(object s, MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Left) ShowSettings();
            };

            clip = new ClipWatcher();
            clip.Changed += OnClipboardChanged;
            SystemEvents.DisplaySettingsChanged += OnDisplayChanged;

            mouseProc = MouseHook;
            keyProc = KeyHook;
            InstallHooks();
            Log.Write("start; monitors " + Log.Mons(localMons) + " side " + cfg.Side + (cfg.Listen ? " listen" : " dial " + cfg.Host));

            // Windows 覺得攔截反應太慢時，會不通知就把它拿掉（之後就偵測不到邊緣、也擋不住本機滑鼠）。
            // 每秒檢查：游標動了、攔截卻沒收到任何事件，就重新裝上
            hookWatch = new System.Windows.Forms.Timer { Interval = 1000 };
            hookWatch.Tick += delegate
            {
                Native.POINT p;
                Native.GetCursorPos(out p);
                bool moved = p.X != watchPos.X || p.Y != watchPos.Y;
                watchPos = new Point(p.X, p.Y);
                CheckMonitors("timer");   // 有時根本不會收到螢幕變更的通知
                if (moved && Environment.TickCount - lastHookTick > 1500)
                {
                    Log.Write("mouse hook got no events while the cursor moved; reinstalling hooks");
                    InstallHooks();
                }
            };
            hookWatch.Start();

            connector = new Thread(ConnectLoop) { IsBackground = true, Name = "KMBridge connect" };
            connector.Start();
            UpdateStatus();

            if (string.IsNullOrEmpty(cfg.Password))
                ui.BeginInvoke((Action)ShowSettings);
        }

        System.Windows.Forms.Timer hookWatch;
        Point watchPos;
        volatile int lastHookTick = Environment.TickCount;

        void InstallHooks()
        {
            if (mouseHook != IntPtr.Zero) Native.UnhookWindowsHookEx(mouseHook);
            if (keyHook != IntPtr.Zero) Native.UnhookWindowsHookEx(keyHook);
            var mod = Native.GetModuleHandle(null);
            mouseHook = Native.SetWindowsHookEx(Native.WH_MOUSE_LL, mouseProc, mod, 0);
            keyHook = Native.SetWindowsHookEx(Native.WH_KEYBOARD_LL, keyProc, mod, 0);
            lastHookTick = Environment.TickCount;
        }

        protected override void ExitThreadCore()
        {
            if (hookWatch != null) hookWatch.Stop();
            stopping = true;
            LeaveRemote(true, double.NaN, "exit");
            var l = link;
            if (l != null) l.Close();
            CloseIncoming();
            wake.Set();
            if (mouseHook != IntPtr.Zero) Native.UnhookWindowsHookEx(mouseHook);
            if (keyHook != IntPtr.Zero) Native.UnhookWindowsHookEx(keyHook);
            SystemEvents.DisplaySettingsChanged -= OnDisplayChanged;
            clip.Dispose();
            tray.Visible = false;
            tray.Dispose();
            Native.RestoreCursors();
            base.ExitThreadCore();
        }

        void Post(Action a)
        {
            try { ui.BeginInvoke(a); }
            catch (InvalidOperationException) { }
        }

        // ── 狀態 ──
        string StatusText()
        {
            var c = cfg;
            if (!c.Enabled) return "已關閉";
            if (string.IsNullOrEmpty(c.Password)) return "請先到「設定…」填密碼";
            if (link != null && link.Ready)
            {
                if (mode == Controlling) return "正在控制 " + peerName + "（Ctrl+Alt+Esc 收回）";
                if (mode == Controlled) return peerName + " 正在控制這台";
                return "已連線 " + peerName + "，在" + Config.SideLabel(c.Side);
            }
            return connState;
        }

        void UpdateStatus()
        {
            if (ui.InvokeRequired) { Post(UpdateStatus); return; }
            if (stopping) return;
            string s = StatusText();
            enabledItem.Checked = cfg.Enabled;
            var c = cfg;
            bool connected = link != null && link.Ready;
            bool error = !connected && c.Enabled && (connError || string.IsNullOrEmpty(c.Password));
            if (mode == Controlling || mode == Controlled) tray.Icon = iconActive;
            else if (connected) tray.Icon = iconOn;
            else if (error) tray.Icon = iconError;
            else tray.Icon = iconOff;
            string mark = connected ? "● 已連線" : (error ? "● 有問題" : "○ 未連線");
            statusItem.Text = mark + "　" + s;
            string tip = (connected ? "鍵鼠共用（已連線）：" : "鍵鼠共用（未連線）：") + s;
            tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;

            // 連上／斷線時跳通知
            if (wasConnected.HasValue && wasConnected.Value != connected && c.Enabled)   // 自己關掉的不用通知
            {
                if (connected) tray.ShowBalloonTip(3000, Program.Title, "已連線 " + peerName, ToolTipIcon.Info);
                else tray.ShowBalloonTip(3000, Program.Title, "跟 " + lastPeer + " 的連線中斷了", ToolTipIcon.Warning);
            }
            wasConnected = connected;
            if (connected) lastPeer = peerName;
        }

        void ApplyConfig(Config c)
        {
            c.Save();
            cfg = c;
            LeaveRemote(true, double.NaN, "settings-changed");
            var l = link;
            if (l != null) l.Close();   // 用新設定重新連線
            CloseIncoming();
            wake.Set();
            UpdateStatus();
        }

        bool settingsOpen;

        void ShowSettings()
        {
            if (settingsOpen) return;
            settingsOpen = true;
            try
            {
                using (var f = new SettingsForm(cfg))
                {
                    if (f.ShowDialog() == DialogResult.OK) ApplyConfig(f.Result);
                }
            }
            finally { settingsOpen = false; }
        }

        void ShowHelp()
        {
            MessageBox.Show(
                "・滑鼠移到另一台那一邊的螢幕邊緣，鍵盤滑鼠就會去控制另一台；從另一台那邊移回來就回到這台\n" +
                "・另一台的鍵盤滑鼠也可以用同樣方式控制這台\n" +
                "・在一台複製文字，另一台可以直接貼上\n" +
                "・控制對方時按 Ctrl+Alt+Esc 可以馬上收回\n\n" +
                "・接上或拔掉延伸螢幕時，控制權會自動回到原本那台\n\n" +
                "連線：一台選「等對方連過來」，另一台選「連到對方」並填它的 IP。\n" +
                "連不上時：確認兩台在同一個網路、另一台的鍵鼠共用有開、IP 和密碼都對；\n" +
                "等對方連過來的那台如果是 Windows，第一次會跳防火牆詢問，要按「允許」。\n" +
                "Windows 的「以系統管理員身分執行」的程式（例如工作管理員）裡，要用系統管理員身分執行 KMBridge 才能操作。",
                Program.Title);
        }

        // ── 連線（背景執行緒） ──
        void ConnectLoop()
        {
            while (!stopping)
            {
                var c = cfg;
                if (!c.Enabled || string.IsNullOrEmpty(c.Password))
                {
                    connState = "";
                    UpdateStatus();
                    wake.WaitOne(2000);
                    continue;
                }
                if (c.Listen)
                {
                    ListenLoop(c);
                    continue;
                }
                IPAddress addr = null;
                try
                {
                    foreach (var a in Dns.GetHostAddresses(c.Host))
                        if (Link.IsPrivate(a)) { addr = a; break; }
                }
                catch (Exception) { }
                if (addr == null)
                {
                    connState = "找不到 " + c.Host + "，或不是區網 IP（例如 192.168.x.x）";
                    UpdateStatus();
                    wake.WaitOne(5000);
                    continue;
                }

                string reason = "closed";
                TcpClient tcp = null;
                try
                {
                    connState = "正在連線 " + c.Host + "…";
                    UpdateStatus();
                    tcp = new TcpClient(addr.AddressFamily);
                    var ar = tcp.BeginConnect(addr, c.Port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(3000)) throw new SocketException((int)SocketError.TimedOut);
                    tcp.EndConnect(ar);
                    var l = new Link(tcp, c.Password, false);
                    link = l;
                    connError = false;
                    reason = l.Run(this);
                    Log.Write("link closed: " + reason);
                    OnDisconnected(l);
                }
                catch (Exception)
                {
                    reason = "connect-failed";
                    if (tcp != null) tcp.Close();
                }
                if (stopping) break;
                connError = reason == "bad-password" || reason == "not-kmbridge";
                switch (reason)
                {
                    case "bad-password": connState = "密碼跟另一台不一樣"; break;
                    case "not-kmbridge": connState = c.Host + " 的連接埠 " + c.Port + " 不是鍵鼠共用"; break;
                    case "connect-failed": connState = "連不上 " + c.Host + "（另一台有開鍵鼠共用、選「等對方連過來」嗎？IP 對嗎？）"; break;
                    default: connState = "跟 " + c.Host + " 的連線斷了，重新連線中…"; break;
                }
                UpdateStatus();
                wake.WaitOne(reason == "bad-password" ? 10000 : 2000);
            }
        }

        // 等對方連過來：一直等到設定改了或程式結束
        readonly List<Link> incoming = new List<Link>();

        void ListenLoop(Config c)
        {
            TcpListener listener;
            try
            {
                listener = new TcpListener(IPAddress.Any, c.Port);
                listener.Start();
            }
            catch (SocketException)
            {
                connError = true;
                connState = "連接埠 " + c.Port + " 被別的程式占用，請到設定換一個";
                UpdateStatus();
                wake.WaitOne(5000);
                return;
            }
            connError = false;
            connState = "等待另一台連線（連接埠 " + c.Port + "）…";
            UpdateStatus();
            try
            {
                while (!stopping && cfg == c)
                {
                    var ar = listener.BeginAcceptTcpClient(null, null);
                    while (!ar.IsCompleted && !stopping && cfg == c)
                        WaitHandle.WaitAny(new[] { ar.AsyncWaitHandle, (WaitHandle)wake }, 2000);
                    if (!ar.IsCompleted) break;
                    TcpClient tcp;
                    try { tcp = listener.EndAcceptTcpClient(ar); }
                    catch (Exception) { continue; }
                    var ep = tcp.Client.RemoteEndPoint as IPEndPoint;
                    lock (incoming)
                    {
                        if (ep == null || !Link.IsPrivate(ep.Address) || incoming.Count >= 4)
                        {
                            tcp.Close();
                            continue;
                        }
                        var l = new Link(tcp, c.Password, true);
                        incoming.Add(l);
                        new Thread(delegate() { RunIncoming(l); }) { IsBackground = true, Name = "KMBridge link" }.Start();
                    }
                }
            }
            finally
            {
                listener.Stop();   // 已經接上的連線留著，ApplyConfig 會關掉
            }
        }

        void RunIncoming(Link l)
        {
            string reason = l.Run(this);
            Log.Write("incoming link closed: " + reason);
            lock (incoming) incoming.Remove(l);
            bool wasCurrent = link == l;
            OnDisconnected(l);
            var c = cfg;
            if (stopping || !c.Listen) return;
            if (reason == "bad-password" && !wasCurrent)
            {
                connError = true;
                connState = "剛才有人連線，但密碼不一樣";
            }
            else if (link == null)
            {
                connError = false;
                connState = "等待另一台連線（連接埠 " + c.Port + "）…";
            }
            UpdateStatus();
        }

        void CloseIncoming()
        {
            lock (incoming)
                foreach (var l in incoming.ToArray()) l.Close();
        }

        void OnDisconnected(Link l)
        {
            // 對方重新連上時，舊的連線已經被新的取代了，不用管
#pragma warning disable 420   // volatile 欄位交給 Interlocked 用沒問題
            if (Interlocked.CompareExchange(ref link, null, l) != l) return;
#pragma warning restore 420
            StopXfer();
            EndControlled();
            Post(delegate { LeaveRemote(false, double.NaN, "disconnected"); });
            UpdateStatus();
        }

        public Dictionary<string, object> GetHello()
        {
            return new Dictionary<string, object> {
                { "t", "hello" }, { "magic", "kmbridge" }, { "os", "windows" },
                { "name", Environment.MachineName }, { "mons", localMons },
            };
        }

        public void OnReady(Link l, Dictionary<string, object> hello)
        {
#pragma warning disable 420
            var old = Interlocked.Exchange(ref link, l);
#pragma warning restore 420
            if (old != null && old != l)
            {
                // 對方重新連線：換成新的
                EndControlled();
                Post(delegate { LeaveRemote(false, double.NaN, "peer-reconnected"); });
                old.Close();
            }
            connError = false;
            remoteMons = ParseMons(hello);
            Log.Write("connected to " + Link.Str(hello, "name") + " (" + Link.Str(hello, "os") + "); local " +
                      Log.Mons(localMons) + " remote " + Log.Mons(remoteMons) + " side " + cfg.Side);
            string n = Link.Str(hello, "name");
            peerName = string.IsNullOrEmpty(n) ? cfg.Host : n;
            Post(delegate { lastClip = ReadClipboard(); });   // 記住目前的剪貼簿，不要一連上就蓋掉對方的
            UpdateStatus();
        }

        static bool SameMons(List<int[]> a, List<int[]> b)
        {
            if (a == null || b == null || a.Count != b.Count) return false;
            for (int i = 0; i < a.Count; i++)
                for (int j = 0; j < 4; j++)
                    if (a[i][j] != b[i][j]) return false;
            return true;
        }

        static List<int[]> ParseMons(Dictionary<string, object> m)
        {
            var list = new List<int[]>();
            object v;
            if (!m.TryGetValue("mons", out v)) return list;
            var arr = v as object[];
            if (arr == null) return list;
            foreach (var item in arr)
            {
                var r = item as object[];
                if (r == null || r.Length != 4) continue;
                try
                {
                    var rect = new int[4];
                    for (int i = 0; i < 4; i++) rect[i] = (int)Math.Round(Convert.ToDouble(r[i], CultureInfo.InvariantCulture));
                    if (rect[2] > 0 && rect[3] > 0) list.Add(rect);
                }
                catch (Exception) { }
            }
            return list;
        }

        // 連線執行緒上執行
        public void OnMessage(Link l, Dictionary<string, object> msg)
        {
            if (l != link) return;
            switch (Link.Str(msg, "t"))
            {
                case "screen":
                {
                    // 另一台的螢幕排列真的變了（接上／拔掉延伸螢幕）：控制中的話先把控制權還回來
                    var mons = ParseMons(msg);
                    Log.Write("peer monitors " + Log.Mons(mons) + (SameMons(mons, remoteMons) ? " (same)" : ""));
                    if (SameMons(mons, remoteMons)) break;
                    remoteMons = mons;
                    Post(delegate { LeaveRemote(true, double.NaN, "peer-monitors-changed"); });
                    break;
                }
                case "enter":
                    Log.Write("peer enters at " + Link.Int(msg, "x") + "," + Link.Int(msg, "y") + " (mode " + mode + ")");
                    if (mode == Controlling)
                    {
                        // 兩邊同時想控制對方：讓給對方
                        int ex = Link.Int(msg, "x"), ey = Link.Int(msg, "y");
                        Post(delegate { LeaveRemote(false, double.NaN, "peer-entered"); mode = Controlled; Native.MoveTo(ex, ey); UpdateStatus(); });
                        break;
                    }
                    mode = Controlled;
                    Native.MoveTo(Link.Int(msg, "x"), Link.Int(msg, "y"));
                    UpdateStatus();
                    break;
                case "leave":
                    Log.Write("peer leaves");
                    EndControlled();
                    UpdateStatus();
                    break;
                case "move":
                    if (mode == Controlled) Native.MoveTo(Link.Int(msg, "x"), Link.Int(msg, "y"));
                    break;
                case "btn":
                    if (mode == Controlled)
                    {
                        int b = Link.Int(msg, "b");
                        bool d = Link.Int(msg, "d") != 0;
                        if (b < 1 || b > 5) break;
                        if (d) { heldButtons.Add(b); Native.Button(b, true); }
                        else if (heldButtons.Remove(b)) Native.Button(b, false);
                    }
                    break;
                case "wheel":
                    if (mode == Controlled) Native.Wheel(Link.Int(msg, "x"), Link.Int(msg, "y"));
                    break;
                case "key":
                    if (mode == Controlled)
                    {
                        int c = Link.Int(msg, "c");
                        bool d = Link.Int(msg, "d") != 0;
                        if (c <= 0 || c > 767) break;
                        if (d) { heldKeys.Add(c); Keymap.Inject(c, true); }   // 重複的「按下」＝連發，照送
                        else if (heldKeys.Remove(c)) Keymap.Inject(c, false);
                    }
                    break;
                case "clip":
                    string text = Link.Str(msg, "text");
                    if (text != null && cfg.Clipboard) Post(delegate { SetClipboard(text); });
                    break;
                case "xstart":
                case "xdata":
                case "xend":
                case "xcancel":
                    OnXfer(Link.Str(msg, "t"), msg);
                    break;
            }
        }

        void EndControlled()
        {
            if (mode != Controlled) return;
            mode = Local;
            foreach (var c in heldKeys) Keymap.Inject(c, false);
            foreach (var b in heldButtons) Native.Button(b, false);
            heldKeys.Clear();
            heldButtons.Clear();
            edgeArmed = false;   // 對方把游標留在邊緣：要先離開邊緣，碰到才算要切換
        }

        volatile bool edgeArmed = true;

        // ── 螢幕 ──
        // 直接問系統（不用 Screen.AllScreens：它會記住舊的清單，接上延伸螢幕後常常還是舊的）
        void RefreshLocalMons()
        {
            var list = Native.Monitors();
            if (list.Count == 0)
                foreach (var s in Screen.AllScreens)
                    list.Add(new[] { s.Bounds.X, s.Bounds.Y, s.Bounds.Width, s.Bounds.Height });
            localMons = list;
        }

        void OnDisplayChanged(object sender, EventArgs e)
        {
            if (ui.InvokeRequired) { Post(delegate { OnDisplayChanged(sender, e); }); return; }
            CheckMonitors("display-changed");
            // Windows 通知時新的排列有時還沒定下來，過一下再看一次
            var t = new System.Windows.Forms.Timer { Interval = 1500 };
            t.Tick += delegate { t.Stop(); t.Dispose(); CheckMonitors("display-changed-later"); };
            t.Start();
        }

        // 螢幕排列真的變了才處理（這個通知在排列沒變時也常常來：螢幕省電、喚醒…）
        bool CheckMonitors(string why)
        {
            var old = localMons;
            RefreshLocalMons();
            if (SameMons(old, localMons))
            {
                if (why.StartsWith("display") && mode == Controlling) Native.HideCursors(true);   // Windows 可能把藏起來的游標載回來了
                return false;
            }
            Log.Write("monitors (" + why + "): " + Log.Mons(localMons) + " (was " + Log.Mons(old) + ")");
            // 這台接上／拔掉延伸螢幕：控制中的話先把控制權還回來
            LeaveRemote(true, double.NaN, "local-monitors-changed");
            var l = link;
            if (l != null && l.Ready)
                l.Send(new Dictionary<string, object> { { "t", "screen" }, { "mons", localMons } });
            return true;
        }

        // ── 控制對方（低階鍵鼠攔截，在畫面執行緒上） ──
        IntPtr MouseHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            lastHookTick = Environment.TickCount;
            if (nCode >= 0)
            {
                var info = (Native.MSLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(Native.MSLLHOOKSTRUCT));
                bool injected = (info.flags & 1) != 0;
                int msg = wParam.ToInt32();
                if (mode == Controlling)
                {
                    if (!injected) RemoteMouse(msg, info);
                    return new IntPtr(1);   // 不讓這台收到
                }
                if (mode == Local && msg == Native.WM_MOUSEMOVE && !injected) CheckEdge(info.pt.X, info.pt.Y);
            }
            return Native.CallNextHookEx(mouseHook, nCode, wParam, lParam);
        }

        IntPtr KeyHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0 && mode == Controlling)
            {
                var info = (Native.KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(Native.KBDLLHOOKSTRUCT));
                if ((info.flags & 0x10) == 0) RemoteKey(info);
                return new IntPtr(1);
            }
            return Native.CallNextHookEx(keyHook, nCode, wParam, lParam);
        }

        static bool ButtonsDown()
        {
            return (Native.GetAsyncKeyState(0x01) & 0x8000) != 0 || (Native.GetAsyncKeyState(0x02) & 0x8000) != 0 ||
                   (Native.GetAsyncKeyState(0x04) & 0x8000) != 0;
        }

        void CheckEdge(int x, int y)
        {
            var l = link;
            var rm = remoteMons;
            if (l == null || !l.Ready || rm.Count == 0) return;
            if (DateTime.UtcNow.Ticks < cooldownUntil || ButtonsDown()) return;
            var c = cfg;
            var local = Geo.BBox(localMons);
            if (!Geo.AtEdge(c.Side, local, x, y)) { edgeArmed = true; return; }
            if (!edgeArmed) return;
            // 真的要切換前再確認一次螢幕排列（游標可能在剛接上、還不知道的延伸螢幕上）
            if (CheckMonitors("edge")) return;
            local = Geo.BBox(localMons);
            if (!Geo.AtEdge(c.Side, local, x, y)) return;

            Geo.Entry(c.Side, local, rm, x, y, out vx, out vy);
            sentX = (int)Math.Round(vx);
            sentY = (int)Math.Round(vy);
            fwdKeys.Clear();
            fwdButtons.Clear();
            mode = Controlling;
            l.SendJson("{\"t\":\"enter\",\"x\":" + sentX + ",\"y\":" + sentY + "}");
            Log.Write("enter from local " + x + "," + y + " -> remote " + sentX + "," + sentY +
                      "; local " + Log.Mons(localMons) + " remote " + Log.Mons(rm));

            // 游標停在主螢幕中間（藏起來），之後每次移動量都是相對於它
            var pb = Screen.PrimaryScreen.Bounds;
            park = new Point(pb.X + pb.Width / 2, pb.Y + pb.Height / 2);
            Native.SetCursorPos(park.X, park.Y);
            Native.HideCursors();
            Native.POINT now;
            Native.GetCursorPos(out now);
            Log.Write("park " + park.X + "," + park.Y + " cursor now " + now.X + "," + now.Y);
            UpdateStatus();
        }

        void RemoteMouse(int msg, Native.MSLLHOOKSTRUCT info)
        {
            var l = link;
            if (l == null || !l.Ready) { LeaveRemote(false, double.NaN, "link-lost"); return; }
            switch (msg)
            {
                case Native.WM_MOUSEMOVE:
                {
                    Native.POINT cur;
                    Native.GetCursorPos(out cur);
                    int dx = info.pt.X - cur.X, dy = info.pt.Y - cur.Y;
                    if (cur.X != park.X || cur.Y != park.Y) Native.SetCursorPos(park.X, park.Y);
                    if (dx == 0 && dy == 0) return;
                    var c = cfg;
                    double f;
                    if (Geo.Step(c.Side, remoteMons, ref vx, ref vy, dx * c.Speed, dy * c.Speed, out f))
                    {
                        LeaveRemote(true, f, "edge");
                        return;
                    }
                    int ix = (int)Math.Round(vx), iy = (int)Math.Round(vy);
                    if (ix != sentX || iy != sentY)
                    {
                        sentX = ix; sentY = iy;
                        l.SendJson("{\"t\":\"move\",\"x\":" + ix + ",\"y\":" + iy + "}");
                    }
                    return;
                }
                case Native.WM_LBUTTONDOWN: SendButton(l, 1, true); return;
                case Native.WM_LBUTTONUP: SendButton(l, 1, false); return;
                case Native.WM_RBUTTONDOWN: SendButton(l, 2, true); return;
                case Native.WM_RBUTTONUP: SendButton(l, 2, false); return;
                case Native.WM_MBUTTONDOWN: SendButton(l, 3, true); return;
                case Native.WM_MBUTTONUP: SendButton(l, 3, false); return;
                case Native.WM_XBUTTONDOWN: SendButton(l, (info.mouseData >> 16) == 1 ? 4 : 5, true); return;
                case Native.WM_XBUTTONUP: SendButton(l, (info.mouseData >> 16) == 1 ? 4 : 5, false); return;
                case Native.WM_MOUSEWHEEL:
                    l.SendJson("{\"t\":\"wheel\",\"x\":0,\"y\":" + (short)(info.mouseData >> 16) + "}");
                    return;
                case Native.WM_MOUSEHWHEEL:
                    l.SendJson("{\"t\":\"wheel\",\"x\":" + (short)(info.mouseData >> 16) + ",\"y\":0}");
                    return;
            }
        }

        void SendButton(Link l, int b, bool down)
        {
            if (down) fwdButtons.Add(b);
            else if (!fwdButtons.Remove(b)) return;
            l.SendJson("{\"t\":\"btn\",\"b\":" + b + ",\"d\":" + (down ? 1 : 0) + "}");
        }

        void RemoteKey(Native.KBDLLHOOKSTRUCT info)
        {
            var l = link;
            if (l == null || !l.Ready) { LeaveRemote(false, double.NaN, "link-lost"); return; }
            bool up = (info.flags & 0x80) != 0;
            bool ext = (info.flags & 0x01) != 0;
            int scan = (int)info.scanCode;
            if (scan == 0x21D) return;                          // AltGr 附帶的假 Ctrl
            // 數字鍵盤附帶的假 Shift 是「延伸的左 Shift」（E0 2A）；右 Shift 在這裡本來就帶延伸旗標，不能丟
            if (ext && scan == 0x2A) return;
            int code = Keymap.ToEvdev(scan, ext, (int)info.vkCode);
            if (code == 0) return;
            if (!up)
            {
                if (code == 1 && (fwdKeys.Contains(29) || fwdKeys.Contains(97)) && (fwdKeys.Contains(56) || fwdKeys.Contains(100)))
                {
                    LeaveRemote(true, double.NaN, "ctrl-alt-esc");   // Ctrl+Alt+Esc
                    return;
                }
                fwdKeys.Add(code);
                l.SendJson("{\"t\":\"key\",\"c\":" + code + ",\"d\":1}");
            }
            else if (fwdKeys.Remove(code))
            {
                l.SendJson("{\"t\":\"key\",\"c\":" + code + ",\"d\":0}");
            }
        }

        // 交還控制權。f：從對方哪個位置回來（NaN＝游標留在原地）
        void LeaveRemote(bool sendLeave, double f, string why)
        {
            if (mode != Controlling) return;
            Log.Write("leave (" + why + ") at remote " + (int)Math.Round(vx) + "," + (int)Math.Round(vy) +
                      (double.IsNaN(f) ? "" : " exit " + f.ToString("0.000", CultureInfo.InvariantCulture)));
            mode = Local;
            var l = link;
            if (sendLeave && l != null)
            {
                foreach (var c in fwdKeys) l.SendJson("{\"t\":\"key\",\"c\":" + c + ",\"d\":0}");
                foreach (var b in fwdButtons) l.SendJson("{\"t\":\"btn\",\"b\":" + b + ",\"d\":0}");
                l.SendJson("{\"t\":\"leave\"}");
            }
            fwdKeys.Clear();
            fwdButtons.Clear();
            Native.RestoreCursors();
            if (!double.IsNaN(f))
            {
                var p = Geo.ExitPoint(cfg.Side, localMons, f);
                Native.SetCursorPos(p.X, p.Y);
            }
            cooldownUntil = DateTime.UtcNow.Ticks + 400 * TimeSpan.TicksPerMillisecond;
            UpdateStatus();
        }

        // ── 剪貼簿的圖片和檔案：收（連線執行緒） ──
        void OnXfer(string t, Dictionary<string, object> msg)
        {
            lock (xLock)
            {
                string id = Link.Str(msg, "id");
                if (t == "xstart")
                {
                    if (xIn != null) { xIn.Abort(); xIn = null; }
                    if (!cfg.Clipboard) return;
                    try
                    {
                        xIn = new XferIn(msg);
                        Log.Write("receiving " + xIn.Kind + " (" + xIn.Total + " bytes)");
                    }
                    catch (Exception e) { Log.Write("ignored incoming transfer: " + e.Message); }
                    return;
                }
                if (xIn == null || xIn.Id != id) return;
                var x = xIn;
                try
                {
                    if (t == "xdata") { x.Write(Link.Str(msg, "d")); return; }
                    xIn = null;
                    if (t == "xcancel") { x.Abort(); return; }
                    var tops = x.Finish();
                    Xfer.CleanRecv(x.Id);
                    Log.Write("received " + x.Kind + " (" + x.Total + " bytes)");
                    Post(delegate { ApplyIncoming(x, tops); });
                }
                catch (Exception e)
                {
                    Log.Write("receive failed: " + e.Message);
                    x.Abort();
                    xIn = null;
                }
            }
        }

        void StopXfer()
        {
            lock (xLock)
            {
                if (xOut != null) { xOut.Cancel(); xOut = null; }
                if (xIn != null) { xIn.Abort(); xIn = null; }
            }
        }

        // 收完的放進剪貼簿（畫面執行緒）
        void ApplyIncoming(XferIn x, List<string> tops)
        {
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    if (x.Kind == "image")
                    {
                        var png = File.ReadAllBytes(tops[0]);
                        MarkX(Xfer.ImageSig(png));
                        var d = new DataObject();
                        d.SetData("PNG", false, new MemoryStream(png));
                        using (var ms = new MemoryStream(png))
                        using (var img = Image.FromStream(ms))
                            d.SetImage(new Bitmap(img));
                        Clipboard.SetDataObject(d, true);
                    }
                    else
                    {
                        var sc = new StringCollection();
                        sc.AddRange(tops.ToArray());
                        MarkX("f:" + string.Join("\n", tops.ToArray()));
                        Clipboard.SetFileDropList(sc);
                        if ((DateTime.UtcNow - x.Started).TotalSeconds > 1.5)
                            tray.ShowBalloonTip(3000, Program.Title, "收到 " + x.Count + " 個檔案／資料夾，可以貼上了", ToolTipIcon.Info);
                    }
                    return;
                }
                catch (ExternalException) { Thread.Sleep(30); }
                catch (Exception e) { Log.Write("clipboard set failed: " + e.Message); return; }
            }
        }

        // ── 剪貼簿的圖片和檔案：送（畫面執行緒） ──
        // 回傳 true：剪貼簿裡是檔案或圖片，已經處理了（不用再當文字送）
        bool SendClipboardObjects(Link l)
        {
            StringCollection drop = null;
            try { if (Clipboard.ContainsFileDropList()) drop = Clipboard.GetFileDropList(); }
            catch (ExternalException) { }
            if (drop != null && drop.Count > 0)
            {
                var paths = new List<string>();
                foreach (string p in drop) paths.Add(p);
                // 從另一台收到的（還在接收資料夾裡）不要再送回去：貼上時檔案總管會改剪貼簿，看起來像又複製了一次
                string root = Xfer.RecvRoot.TrimEnd('\\') + "\\";
                if (paths.TrueForAll(x => x.StartsWith(root, StringComparison.OrdinalIgnoreCase)))
                {
                    Log.Write("not sending files: received from peer");
                    return true;
                }
                if (DupX("f:" + string.Join("\n", paths.ToArray())))
                {
                    Log.Write("not sending files: same as just now");
                    return true;
                }
                // 資料夾可能很大，列檔案在背景做
                new Thread(delegate()
                {
                    long total;
                    string error;
                    var list = Xfer.ListFiles(paths, out total, out error);
                    if (list == null)
                    {
                        Log.Write("not sending files: " + error + " (" + string.Join(" | ", paths.ToArray()) + ")");
                        if (error == "too-big" || error == "too-many")
                            Post(delegate {
                                tray.ShowBalloonTip(3000, Program.Title, error == "too-big"
                                    ? "檔案太大（一次最多 " + Xfer.MaxFiles / 1024 / 1024 + " MB），沒有傳到另一台"
                                    : "檔案太多（一次最多 " + Xfer.MaxEntries + " 個），沒有傳到另一台", ToolTipIcon.Warning);
                            });
                        return;
                    }
                    StartOut(l, "files", list, null, total);
                }) { IsBackground = true, Name = "KMBridge list files" }.Start();
                return true;
            }
            // 圖片：有文字的話當文字送（例如從 Office 複製的表格也會附一張圖）
            bool hasText = false;
            try { hasText = Clipboard.ContainsText(); } catch (ExternalException) { }
            if (hasText) return false;
            byte[] png = ReadClipboardPng();
            if (png == null) return false;
            if (DupX(Xfer.ImageSig(png))) return true;
            if (png.Length > Xfer.MaxImage) { Log.Write("not sending image: " + png.Length + " bytes"); return true; }
            StartOut(l, "image", new List<Xfer.Entry> { new Xfer.Entry { P = "image.png", N = png.Length } }, png, png.Length);
            return true;
        }

        void StartOut(Link l, string kind, List<Xfer.Entry> entries, byte[] data, long total)
        {
            lock (xLock)
            {
                if (l != link || !l.Ready) return;
                if (xOut != null) xOut.Cancel();
                Log.Write("sending " + kind + " (" + total + " bytes)");
                xOut = new XferOut(l, kind, entries, data, total);
            }
        }

        static byte[] ReadClipboardPng()
        {
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    var d = Clipboard.GetDataObject();
                    if (d == null) return null;
                    if (d.GetDataPresent("PNG"))
                    {
                        var ms = d.GetData("PNG") as MemoryStream;
                        if (ms != null) return ms.ToArray();
                    }
                    if (!Clipboard.ContainsImage()) return null;
                    using (var img = Clipboard.GetImage())
                    using (var ms = new MemoryStream())
                    {
                        if (img == null) return null;
                        img.Save(ms, ImageFormat.Png);
                        return ms.ToArray();
                    }
                }
                catch (ExternalException) { Thread.Sleep(30); }
                catch (Exception) { return null; }
            }
            return null;
        }

        // ── 剪貼簿（畫面執行緒） ──
        static string ReadClipboard()
        {
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    if (!Clipboard.ContainsText()) return null;
                    return Clipboard.GetText().Replace("\r\n", "\n");
                }
                catch (ExternalException) { Thread.Sleep(30); }
            }
            return null;
        }

        void OnClipboardChanged()
        {
            var l = link;
            if (l == null || !l.Ready || !cfg.Clipboard) return;
            if (SendClipboardObjects(l)) return;
            string text = ReadClipboard();
            if (string.IsNullOrEmpty(text) || text == lastClip) return;
            lastClip = text;
            if (text.Length <= MaxClip)
                l.Send(new Dictionary<string, object> { { "t", "clip" }, { "text", text } });
        }

        void SetClipboard(string text)
        {
            lastClip = text;
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    if (text.Length == 0) Clipboard.Clear();
                    else Clipboard.SetText(text.Replace("\r\n", "\n").Replace("\n", "\r\n"));
                    return;
                }
                catch (ExternalException) { Thread.Sleep(30); }
            }
        }

        static Icon MakeIcon(Color fill)
        {
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (var path = new GraphicsPath())
                {
                    var r = new RectangleF(7, 2, 18, 28);
                    float d = 16;
                    path.AddArc(r.X, r.Y, d, d, 180, 90);
                    path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
                    path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
                    path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
                    path.CloseFigure();
                    using (var b = new SolidBrush(fill)) g.FillPath(b, path);
                    using (var p = new Pen(Color.FromArgb(40, 40, 40), 2)) { g.DrawPath(p, path); g.DrawLine(p, 16, 3, 16, 12); g.DrawLine(p, 8, 12, 24, 12); }
                }
                IntPtr h = bmp.GetHicon();
                var icon = (Icon)Icon.FromHandle(h).Clone();
                Native.DestroyIcon(h);
                return icon;
            }
        }
    }

    // ───────────────────────── 設定視窗 ─────────────────────────
    class SettingsForm : Form
    {
        public Config Result;
        readonly TextBox host, pw;
        readonly NumericUpDown port, speed;
        readonly ComboBox side, how;
        readonly CheckBox enabled, clipboard, autostart;

        public SettingsForm(Config c)
        {
            Text = Program.Title + " 設定";
            Font = new Font("Microsoft JhengHei UI", 10f);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(12);
            TopMost = true;

            var t = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Fill };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Controls.Add(t);

            enabled = new CheckBox { Text = "啟用鍵鼠共用", Checked = c.Enabled, AutoSize = true };
            how = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 220 };
            how.Items.AddRange(new object[] { "等對方連過來", "連到對方（要填對方的 IP）" });
            how.SelectedIndex = c.Listen ? 0 : 1;
            host = new TextBox { Text = c.Host, Width = 220, Enabled = !c.Listen };
            how.SelectedIndexChanged += delegate { host.Enabled = how.SelectedIndex == 1; };
            pw = new TextBox { Text = c.Password, Width = 220, UseSystemPasswordChar = true };
            port = new NumericUpDown { Minimum = 1024, Maximum = 65535, Value = c.Port, Width = 100 };
            side = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 100 };
            side.Items.AddRange(Config.SideLabels);
            side.SelectedIndex = Math.Max(Array.IndexOf(Config.Sides, c.Side), 0);
            speed = new NumericUpDown { Minimum = 0.3m, Maximum = 4m, DecimalPlaces = 1, Increment = 0.1m, Value = (decimal)c.Speed, Width = 100 };
            clipboard = new CheckBox { Text = "同步剪貼簿：文字、圖片、檔案（一台複製，另一台貼上）", Checked = c.Clipboard, AutoSize = true };
            autostart = new CheckBox { Text = "開機自動啟動", Checked = Config.AutoStart, AutoSize = true };

            AddRow(t, null, enabled);
            AddRow(t, "連線方式", how);
            AddRow(t, "對方的 IP", host);
            AddRow(t, "密碼（兩台要一樣）", pw);
            AddRow(t, "連接埠（兩台要一樣）", port);
            AddRow(t, "另一台的螢幕在這台的", side);
            AddRow(t, "控制另一台時滑鼠速度", speed);
            AddRow(t, null, clipboard);
            AddRow(t, null, autostart);
            var hint = new Label
            {
                AutoSize = true, MaximumSize = new Size(440, 0), ForeColor = Color.DimGray,
                Text = "兩台中一台選「等對方連過來」，另一台選「連到對方」並填它的 IP。\n" +
                       "這台的 IP：" + LocalIPs() + "\n" +
                       "Ubuntu 的 IP 在它頂端列的滑鼠圖示選單裡看得到。\n" +
                       "另一台也要設定「這台在它的哪一邊」，通常是相反的方向。",
            };
            t.Controls.Add(hint);
            t.SetColumnSpan(hint, 2);

            var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
            var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, AutoSize = true };
            var ok = new Button { Text = "確定", AutoSize = true };
            ok.Click += delegate { OnOk(); };
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            t.Controls.Add(buttons);
            t.SetColumnSpan(buttons, 2);
            AcceptButton = ok;
            CancelButton = cancel;
            Result = c.Clone();
        }

        static string LocalIPs()
        {
            var list = new List<string>();
            try
            {
                foreach (var a in Dns.GetHostAddresses(Dns.GetHostName()))
                    if (a.AddressFamily == AddressFamily.InterNetwork && Link.IsPrivate(a)) list.Add(a.ToString());
            }
            catch (Exception) { }
            return list.Count > 0 ? string.Join("、", list.ToArray()) : "（找不到區網 IP）";
        }

        static void AddRow(TableLayoutPanel t, string label, Control c)
        {
            c.Margin = new Padding(3, 5, 3, 5);
            if (label == null)
            {
                t.Controls.Add(c);
                t.SetColumnSpan(c, 2);
                return;
            }
            t.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 12, 3) });
            t.Controls.Add(c);
        }

        void OnOk()
        {
            bool listen = how.SelectedIndex == 0;
            string h = listen ? "" : host.Text.Trim();
            IPAddress a;
            if (IPAddress.TryParse(h, out a) && !Link.IsPrivate(a))
            {
                MessageBox.Show(this, "只能連同一個區網裡的電腦（例如 192.168.x.x、10.x.x.x）。", Program.Title);
                return;
            }
            if (enabled.Checked && !listen && h.Length == 0)
            {
                MessageBox.Show(this, "請填對方的 IP。", Program.Title);
                return;
            }
            if (enabled.Checked && pw.Text.Length == 0)
            {
                MessageBox.Show(this, "請填密碼（兩台要一樣）。", Program.Title);
                return;
            }
            Result.Enabled = enabled.Checked;
            Result.Host = h;
            Result.Password = pw.Text;
            Result.Port = (int)port.Value;
            Result.Side = Config.Sides[Math.Max(side.SelectedIndex, 0)];
            Result.Speed = (double)speed.Value;
            Result.Clipboard = clipboard.Checked;
            try { Config.AutoStart = autostart.Checked; } catch (Exception) { }
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
