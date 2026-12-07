#!/usr/bin/env python3
"""End-to-end: rule sua goi UDP that di qua relay.

Khoi dong echo server UDP + Phantom (node), them rule qua REST API,
gui datagram, kiem tra byte da bi thay doi va capture co ghi lai.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTTP = 5699
UDP_RELAY = 9699
UDP_ECHO = 10601


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.15)
    return False


def echo_server(stop):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", UDP_ECHO))
    sock.settimeout(0.3)
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        sock.sendto(data, addr)
    sock.close()


def api(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}/api/v1/{path}", data=data,
                                 method=method or ("POST" if data else "GET"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as res:
        return json.loads(res.read().decode())


def main():
    stop = threading.Event()
    thread = threading.Thread(target=echo_server, args=(stop,), daemon=True)
    thread.start()
    env = dict(os.environ, HTTP_PORT=str(HTTP), UDP_PORT=str(UDP_RELAY), TCP_PORT=str(UDP_RELAY + 1),
               RELAY_HOST="127.0.0.1", RELAY_UDP=str(UDP_ECHO), RELAY_TCP=str(UDP_ECHO),
               RULES_FILE=os.path.join(ROOT, "tests", "rules-e2e.tmp.json"), LOG_LEVEL="warn")
    server = subprocess.Popen(["node", "Backend/server.js"],
                              cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert wait_port(HTTP), "HTTP khong len"
        time.sleep(0.5)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(3)
        client.sendto(bytes.fromhex("41424310"), ("127.0.0.1", UDP_RELAY))
        time.sleep(0.5)
        try:
            while True:
                client.recvfrom(65535)
        except socket.timeout:
            pass
        rule = api("rules", {"match": "4243", "replace": "7879", "dir": "c2s"})
        assert rule["rule"]["id"] == 1, rule
        client.sendto(bytes.fromhex("41424310"), ("127.0.0.1", UDP_RELAY))
        reply, _ = client.recvfrom(65535)
        assert reply.hex() == "41787910", reply.hex()
        client.sendto(bytes.fromhex("41111110"), ("127.0.0.1", UDP_RELAY))
        reply, _ = client.recvfrom(65535)
        assert reply.hex() == "41111110", reply.hex()
        packets = api("packets")["packets"]
        assert any(p["dir"] == "c2s" and p["matched"] == [1] for p in packets), packets
        api("rules", {"id": 1}, method="DELETE")
        assert api("rules")["rules"] == []

        # ---- delay: do tre thuc te qua relay ----
        api("rules", {"dir": "c2s", "match": "1111", "action": "delay", "delay_ms": 300})
        start = time.time()
        client.sendto(bytes.fromhex("41111110"), ("127.0.0.1", UDP_RELAY))
        client.recvfrom(65535)
        elapsed = time.time() - start
        assert elapsed >= 0.25, elapsed
        api("rules", {"id": 2}, method="DELETE")
        print("PASS e2e delay: %.2fs (>= 0.3s dat)" % elapsed)
        print("PASS e2e: rule replace goi UDP that, khong match thi giu nguyen, capture + delete OK")
    finally:
        stop.set()
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        p = os.path.join(ROOT, "tests", "rules-e2e.tmp.json")
        if os.path.exists(p):
            os.remove(p)


if __name__ == "__main__":
    main()
