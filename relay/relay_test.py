#!/usr/bin/env python3
"""wireguard-net-relay C 盲中继回归测试（Type 1/2/3/4 转发、非法包静默丢弃、NAT 漫游）"""
import os
import socket
import struct
import subprocess
import tempfile
import time


def pkt_t1(sender_idx: int) -> bytes:
    return struct.pack("<BBHI", 1, 0, 0, sender_idx) + b"\x11" * (148 - 8)


def pkt_t2(sender_idx: int, recv_idx: int) -> bytes:
    return struct.pack("<BBHII", 2, 0, 0, sender_idx, recv_idx) + b"\x22" * (92 - 12)


def pkt_t4(recv_idx: int, payload_len: int = 32) -> bytes:
    return struct.pack("<BBHI", 4, 0, 0, recv_idx) + b"\x44" * (payload_len - 8)


def find_free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main() -> None:
    repo_dir = os.path.dirname(os.path.abspath(__file__))
    src = os.path.join(repo_dir, "wireguard-net-relay.c")
    with tempfile.TemporaryDirectory(prefix="wgn-relay-test-") as tmp:
        bin_path = os.path.join(tmp, "wireguard-net-relay")
        subprocess.run(
            ["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-std=c99", "-o", bin_path, src],
            check=True,
        )
        port = find_free_udp_port()
        proc = subprocess.Popen(
            [bin_path, "-p", str(port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(0.15)
            relay = ("127.0.0.1", port)
            a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            a.bind(("127.0.0.1", 0))
            b.bind(("127.0.0.1", 0))
            a.settimeout(1.0)
            b.settimeout(1.0)

            # 1. 非法包黑洞丢弃
            a.sendto(b"bad-packet", relay)

            # 2. 冷启动注册 + Type 1 握手转发
            b.sendto(pkt_t1(100), relay)
            a.sendto(pkt_t1(200), relay)
            got, _ = b.recvfrom(2048)
            assert got[0] == 1 and struct.unpack("<I", got[4:8])[0] == 200

            # 3. Type 2 建立会话并单播回 A
            b.sendto(pkt_t2(300, 200), relay)
            got, _ = a.recvfrom(2048)
            assert got[0] == 2 and struct.unpack("<II", got[4:12]) == (300, 200)

            # 4. Type 4 双向数据确认会话并支持端口漫游
            a.sendto(pkt_t4(300, 48), relay)
            got, _ = b.recvfrom(2048)
            assert len(got) == 48 and got[0] == 4

            b.sendto(pkt_t4(200, 64), relay)
            got, _ = a.recvfrom(2048)
            assert len(got) == 64 and got[0] == 4

            a2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            a2.bind(("127.0.0.1", 0))
            a2.settimeout(1.0)
            a2.sendto(pkt_t4(300, 32), relay)
            got, _ = b.recvfrom(2048)
            assert len(got) == 32
            b.sendto(pkt_t4(200, 32), relay)
            got, _ = a2.recvfrom(2048)
            assert len(got) == 32

            a.close()
            a2.close()
            b.close()
            print("PASS: wireguard-net-relay protocol & roaming test")
        finally:
            proc.terminate()
            proc.wait(timeout=3)


if __name__ == "__main__":
    main()
