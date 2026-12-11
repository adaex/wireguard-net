#!/usr/bin/env python3
"""wireguard-net-relay C 盲中继回归测试（Type 1/2/3/4 转发、非法包静默丢弃、NAT 漫游与稳态安全）"""
import os
import signal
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


def new_udp_sock(timeout: float = 1.0) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(timeout)
    return s


def drain_once(sock: socket.socket, timeout: float = 0.25, restore: float = 1.0) -> None:
    sock.settimeout(timeout)
    try:
        sock.recvfrom(2048)
    except socket.timeout:
        pass
    sock.settimeout(restore)


def find_free_udp_port() -> int:
    s = new_udp_sock()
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
            ready_line = proc.stderr.readline().decode("utf-8", errors="replace")
            assert "listening on" in ready_line, f"relay failed to start: {ready_line!r}"
            relay = ("127.0.0.1", port)
            a, b = new_udp_sock(), new_udp_sock()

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

            # 4. Type 4 双向数据确认会话并支持同 IP NAT 端口漫游
            a.sendto(pkt_t4(300, 48), relay)
            got, _ = b.recvfrom(2048)
            assert len(got) == 48 and got[0] == 4

            b.sendto(pkt_t4(200, 64), relay)
            got, _ = a.recvfrom(2048)
            assert len(got) == 64 and got[0] == 4

            a2 = new_udp_sock()
            a2.sendto(pkt_t4(300, 32), relay)
            got, _ = b.recvfrom(2048)
            assert len(got) == 32
            b.sendto(pkt_t4(200, 32), relay)
            got, _ = a2.recvfrom(2048)
            assert len(got) == 32

            # 5. 稳态安全：已存在 2 个 verified peer 后，Type 1 绝不扇出给未验证攻击者
            attacker = new_udp_sock(timeout=0.25)
            attacker.sendto(pkt_t1(999), relay)
            for sock in (a2, b):
                drain_once(sock)
            b.sendto(pkt_t1(400), relay)
            got, _ = a2.recvfrom(2048)
            assert got[0] == 1 and struct.unpack("<I", got[4:8])[0] == 400
            try:
                leaked, _ = attacker.recvfrom(2048)
                raise AssertionError(f"steady-state Type 1 leaked to unverified peer: {leaked[:8]!r}")
            except socket.timeout:
                pass

            # 6. 稳态安全：未验证源发送伪造 Type 2 不得销毁已验证发起方的 pending 槽位
            attacker.sendto(pkt_t2(888, 400), relay)
            drain_once(b)
            a2.sendto(pkt_t2(401, 400), relay)
            got, _ = b.recvfrom(2048)
            assert got[0] == 2 and struct.unpack("<II", got[4:12]) == (401, 400)

            # 7. SIGUSR1 统计快照应包含独立 drop_roam 计数项
            proc.send_signal(signal.SIGUSR1)
            time.sleep(0.1)

            for sock in (attacker, a, a2, b):
                sock.close()
        finally:
            proc.terminate()
            _, stderr_bytes = proc.communicate(timeout=3)
        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        assert "drop_roam=0" in stderr_text, f"missing drop_roam in stats: {stderr_text!r}"
        print("PASS: wireguard-net-relay protocol, roaming & security hardening test")


if __name__ == "__main__":
    main()
