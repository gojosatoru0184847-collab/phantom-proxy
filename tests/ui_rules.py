#!/usr/bin/env python3
"""UI test: dashboard them / bat-tat / xoa rule + hien packet capture.

Can Chromium headless (CDP). Tu bo qua neu khong co chromium.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

from websockets.sync.client import connect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTTP = 5799
UDP_RELAY = 9799
UDP_ECHO = 10701
PROFILE = "/data/user/0/ai.antigem/files/usr/tmp/opencode/cdp-ui-rules"
PORT = 9225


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


def main():
    if not shutil.which("chromium-browser"):
        print("SKIP: khong co chromium-browser")
        return
    if os.path.isdir(PROFILE):
        shutil.rmtree(PROFILE, ignore_errors=True)
    stop = threading.Event()
    threading.Thread(target=echo_server, args=(stop,), daemon=True).start()
    env = dict(os.environ, HTTP_PORT=str(HTTP), UDP_PORT=str(UDP_RELAY), TCP_PORT=str(UDP_RELAY + 1),
               RELAY_HOST="127.0.0.1", RELAY_UDP=str(UDP_ECHO), RELAY_TCP=str(UDP_ECHO),
               RULES_FILE=os.path.join(ROOT, "tests", "rules-ui.tmp.json"), LOG_LEVEL="warn")
    server = subprocess.Popen(["node", "Backend/server.js"], cwd=ROOT, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    chrome = subprocess.Popen([
        "chromium-browser", "--headless=new", "--no-sandbox", "--disable-gpu",
        "--disable-dev-shm-usage", "--no-first-run", f"--remote-debugging-port={PORT}",
        f"--user-data-dir={PROFILE}", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_port(HTTP), "server khong len"
        ws_url = None
        for _ in range(60):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json/version", timeout=2) as r:
                    ws_url = json.loads(r.read().decode())["webSocketDebuggerUrl"]
                break
            except Exception:
                time.sleep(0.5)
        assert ws_url, "chromium khong len"

        with connect(ws_url, max_size=64 * 1024 * 1024) as ws:
            counter = [0]

            def send(method, params=None, session=None):
                counter[0] += 1
                mid = counter[0]
                msg = {"id": mid, "method": method, "params": params or {}}
                if session:
                    msg["sessionId"] = session
                ws.send(json.dumps(msg))
                while True:
                    m = json.loads(ws.recv())
                    if m.get("id") == mid:
                        return m.get("result", {})

            target = send("Target.createTarget", {"url": "about:blank"})["targetId"]
            ses = send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
            send("Page.enable", session=ses)
            send("Runtime.enable", session=ses)

            def ev(expr):
                r = send("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True}, ses)
                if "exceptionDetails" in r:
                    return "EXC:" + str(r["exceptionDetails"])[:150]
                return r.get("result", {}).get("value")

            send("Page.navigate", {"url": f"http://127.0.0.1:{HTTP}/"}, ses)
            for _ in range(60):
                if ev("document.readyState") == "complete":
                    break
                time.sleep(0.5)
            time.sleep(1.5)

            assert ev("!!document.querySelector('#btn-rule-add')"), "thieu form rule"
            ev("$('rule-match').value='4142';$('rule-replace').value='7879';$('btn-rule-add').click();")
            time.sleep(1.5)
            rules_text = ev("document.querySelector('#rules-list').textContent")
            assert "4142" in rules_text and "7879" in rules_text, rules_text
            print("PASS ui: them rule qua form ->", rules_text.strip()[:90])

            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(2)
            client.sendto(bytes.fromhex("41424344"), ("127.0.0.1", UDP_RELAY))
            time.sleep(1.0)
            ev("$('btn-packets-refresh').click()")
            time.sleep(1.5)
            packets = ev("$('packets-box').textContent")
            assert "41424344" in packets and "rule 1" in packets, packets
            print("PASS ui: packet hien thi kem rule khop")

            ev("document.querySelector('#rules-list .btn').click()")
            time.sleep(1.5)
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP}/api/v1/rules", timeout=5) as r:
                rule = json.loads(r.read().decode())["rules"][0]
            assert rule["enabled"] is False and rule["hits"] >= 1, rule
            print("PASS ui: toggle OFF + dem hits =", rule["hits"])

            ev("document.querySelector('#rules-list .btn.danger').click()")
            time.sleep(1.5)
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP}/api/v1/rules", timeout=5) as r:
                assert json.loads(r.read().decode())["rules"] == []
            print("PASS ui: xoa rule")
    finally:
        stop.set()
        server.terminate()
        chrome.terminate()
        for proc in (server, chrome):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        path = os.path.join(ROOT, "tests", "rules-ui.tmp.json")
        if os.path.exists(path):
            os.remove(path)


if __name__ == "__main__":
    main()
