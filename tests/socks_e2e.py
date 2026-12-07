#!/usr/bin/env python3
"""E2E cho SOCKS5 front: UDP ASSOCIATE + TCP CONNECT co rule sua goi tin."""
import json
import os
import socket
import struct
import subprocess
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTTP = 5899
SOCKS = 9798
ECHO_UDP = 10801
ECHO_TCP = 10802


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.15)
    return False


def udp_echo(stop):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", ECHO_UDP))
    sock.settimeout(0.3)
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        sock.sendto(data, addr)
    sock.close()


def tcp_echo(stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_TCP))
    srv.listen(5)
    srv.settimeout(0.3)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        with conn:
            while True:
                data = conn.recv(65535)
                if not data:
                    break
                conn.sendall(data)
    srv.close()


def api(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}/api/v1/{path}", data=data,
                                 method=method or ("POST" if data else "GET"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as res:
        return json.loads(res.read().decode())


def main():
    stop = threading.Event()
    threading.Thread(target=udp_echo, args=(stop,), daemon=True).start()
    threading.Thread(target=tcp_echo, args=(stop,), daemon=True).start()
    env = dict(os.environ, HTTP_PORT=str(HTTP), UDP_PORT=str(SOCKS + 100), TCP_PORT=str(SOCKS + 101),
               SOCKS_PORT=str(SOCKS), SOCKS_BIND="127.0.0.1",
               RULES_FILE=os.path.join(ROOT, "tests", "socks.tmp.json"), LOG_LEVEL="warn")
    server = subprocess.Popen(["node", "Backend/server.js"], cwd=ROOT, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        assert wait_port(HTTP), "HTTP khong len"
        assert wait_port(SOCKS), "SOCKS khong len"
        api("rules", {"dir": "c2s", "match": "4142", "replace": "7879"})

        # ---- UDP ASSOCIATE data plane ----
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(3)
        header = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", ECHO_UDP)
        client.sendto(header + bytes.fromhex("41424344"), ("127.0.0.1", SOCKS))
        reply, _ = client.recvfrom(65535)
        assert reply[3] == 1, reply
        assert reply[10:] == bytes.fromhex("78794344"), reply.hex()

        # ---- TCP CONNECT ----
        tcp = socket.create_connection(("127.0.0.1", SOCKS), timeout=3)
        tcp.sendall(b"\x05\x01\x00")
        assert tcp.recv(2) == b"\x05\x00"
        tcp.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", ECHO_TCP))
        rep = tcp.recv(10)
        assert rep[0] == 5 and rep[1] == 0, rep.hex()
        tcp.sendall(bytes.fromhex("41424344"))
        echoed = tcp.recv(4)
        assert echoed == bytes.fromhex("78794344"), echoed.hex()
        tcp.close()

        # ---- dst filter + drop: goi khong duoc gui di (kieu freeze) ----
        api("rules", {"dir": "c2s", "match": "4444", "action": "drop", "dst": ":%d" % ECHO_UDP})
        client.settimeout(1.0)
        client.sendto(header + bytes.fromhex("4444"), ("127.0.0.1", SOCKS))
        try:
            client.recvfrom(65535)
            raise AssertionError("le ra phai bi drop")
        except socket.timeout:
            pass
        api("rules", {"id": 2}, method="DELETE")

        rules = api("rules")["rules"]
        assert rules[0]["hits"] >= 2, rules
        print("PASS socks: UDP ASSOCIATE + TCP CONNECT qua rule, hits =", rules[0]["hits"])
    finally:
        stop.set()
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        p = os.path.join(ROOT, "tests", "socks.tmp.json")
        if os.path.exists(p):
            os.remove(p)


if __name__ == "__main__":
    main()
