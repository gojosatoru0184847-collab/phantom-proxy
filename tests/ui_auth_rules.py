#!/usr/bin/env python3
"""Authenticated UI test using headless Chromium + CDP with API_SECRET + TEA_KEY + RUDP capture.

Covers every check in ui.py (auth rejection, SSE sync across tabs, reload, reset,
390/1280px responsive check, zero JS errors) plus RUDP/TEA dashboard features.
Skips cleanly only if chromium-browser is absent.
"""
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.request

from websockets.sync.client import connect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTTP = 5895
UDP_RELAY = 9895
UDP_ECHO = 10895
PORT = 9226
PROFILE = "/data/user/0/ai.antigem/files/usr/tmp/opencode/cdp-ui-auth"
SECRET = "auth-ui-secret-99"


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


def build_rudp(seq=7, cmd=0x0315, xor=0xEA, payload=b"\x11" * 16):
    hdr = bytearray(10)
    hdr[0] = 0x99
    hdr[1] = 0x22
    hdr[2] = ((seq >> 8) & 0xFF) ^ xor
    hdr[3] = (seq & 0xFF) ^ xor
    hdr[4] = 14 ^ xor
    hdr[5] = 1 ^ xor
    hdr[6] = (cmd & 0xFF) ^ xor
    hdr[7] = ((cmd >> 8) & 0xFF) ^ xor
    hdr[8] = (len(payload) & 0xFF) ^ xor
    hdr[9] = ((len(payload) >> 8) & 0xFF) ^ xor
    return bytes(hdr) + payload


def main():
    if not shutil.which("chromium-browser"):
        print("SKIP: khong co chromium-browser")
        return
    if os.path.isdir(PROFILE):
        shutil.rmtree(PROFILE, ignore_errors=True)
    stop = threading.Event()
    threading.Thread(target=echo_server, args=(stop,), daemon=True).start()
    rules_tmp = os.path.join(ROOT, "tests", "rules-ui-auth.tmp.json")
    env = dict(os.environ, HTTP_PORT=str(HTTP), UDP_PORT=str(UDP_RELAY), TCP_PORT=str(UDP_RELAY + 1),
               RELAY_HOST="127.0.0.1", RELAY_UDP=str(UDP_ECHO), RELAY_TCP=str(UDP_ECHO),
               API_SECRET=SECRET, RULES_FILE=rules_tmp, LOG_LEVEL="warn")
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
            page_errors = []

            def send(method, params=None, session=None):
                counter[0] += 1
                mid = counter[0]
                msg = {"id": mid, "method": method, "params": params or {}}
                if session:
                    msg["sessionId"] = session
                ws.send(json.dumps(msg))
                while True:
                    m = json.loads(ws.recv())
                    if m.get("method") == "Runtime.exceptionThrown":
                        page_errors.append(m.get("params"))
                    if m.get("id") == mid:
                        return m.get("result", {})

            target = send("Target.createTarget", {"url": "about:blank"})["targetId"]
            ses = send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
            send("Page.enable", session=ses)
            send("Runtime.enable", session=ses)
            send("Emulation.setDeviceMetricsOverride", {
                "width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True,
            }, ses)

            def ev(expr, session=ses):
                r = send("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True}, session)
                if "exceptionDetails" in r:
                    raise AssertionError("JS EXC: " + str(r["exceptionDetails"])[:200])
                return r.get("result", {}).get("value")

            url = f"http://127.0.0.1:{HTTP}/"
            send("Page.navigate", {"url": url}, ses)
            for _ in range(60):
                if ev("document.readyState") == "complete":
                    break
                time.sleep(0.5)
            time.sleep(1.5)

            # 1) Unauthenticated with API_SECRET: 13 features + SSE online + reject toggle
            assert ev("document.querySelectorAll('.feat-row').length") == 13
            assert ev("$('conn-badge').textContent") == "online"
            assert "API key" in ev("$('auth-status').textContent")
            ev("document.querySelector('.tog[aria-label=\"moco\"]').click()")
            time.sleep(0.8)
            assert "unauthorized" in ev("$('log-box').textContent")
            assert ev("document.querySelector('.tog[aria-label=\"moco\"] input').checked") is False
            print("PASS auth-ui: 13 features + SSE online + unauthorized toggle rolled back")

            # 2) Submit valid API secret -> auth-status updates, cfg-box + profiles load
            ev(f"$('api-key').value='{SECRET}'; document.querySelector('#auth-form button').click();")
            time.sleep(1.5)
            assert ev("$('auth-status').textContent") == "API disambungkan."
            assert "inbounds" in ev("$('cfg-box').textContent")
            feat_text = ev("$('features-list').textContent")
            assert "1 rule proxy" in feat_text, feat_text
            print("PASS auth-ui: login loads config + profiles (1 rule proxy)")

            # 3) Second tab SSE sync + reload persistence + reset
            t2 = send("Target.createTarget", {"url": "about:blank"})["targetId"]
            ses2 = send("Target.attachToTarget", {"targetId": t2, "flatten": True})["sessionId"]
            send("Page.enable", session=ses2)
            send("Runtime.enable", session=ses2)
            send("Page.navigate", {"url": url}, ses2)
            for _ in range(60):
                if ev("document.readyState", ses2) == "complete":
                    break
                time.sleep(0.3)
            time.sleep(1.0)
            ev("document.querySelector('.tog[aria-label=\"moco\"]').click()", ses)
            time.sleep(0.8)
            assert ev("document.querySelector('.tog[aria-label=\"moco\"] input').checked", ses) is True
            assert ev("document.querySelector('.tog[aria-label=\"moco\"] input').checked", ses2) is True
            send("Page.reload", {}, ses)
            for _ in range(60):
                if ev("document.readyState", ses) == "complete":
                    break
                time.sleep(0.3)
            time.sleep(1.0)
            assert ev("$('api-key').value", ses) == SECRET
            assert ev("document.querySelector('.tog[aria-label=\"moco\"] input').checked", ses) is True
            ev("$('btn-reset').click()", ses)
            time.sleep(0.8)
            assert ev("document.querySelectorAll('.tog input:checked').length", ses) == 0
            assert ev("document.querySelectorAll('.tog input:checked').length", ses2) == 0
            print("PASS auth-ui: 2-tab SSE sync + reload persistence + reset")

            # 4) Set QQ-TEA key via UI & verify RUDP capture filter + decode
            ev("$('tea-key-input').value='00112233445566778899aabbccddeeff'; $('btn-tea-set').click();")
            time.sleep(1.0)
            assert "DA NAP" in ev("$('tea-status').textContent")
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.settimeout(2)
            udp.sendto(build_rudp(seq=9, cmd=0x0315), ("127.0.0.1", UDP_RELAY))
            udp.recvfrom(65535)
            udp.sendto(b"not-rudp-1234", ("127.0.0.1", UDP_RELAY))
            udp.recvfrom(65535)
            udp.close()

            ev("$('pkt-filter-rudp').checked = true; $('btn-packets-refresh').click();")
            time.sleep(1.0)
            pkts = ev("$('packets-box').textContent")
            assert "[RUDP seq=9 " in pkts and "cmd=0x0315" in pkts and "6e6f742d" not in pkts, pkts
            print("PASS auth-ui: TeaKey set + RUDP filter & header decode")

            # 5) Responsive overflow check (390x844 and 1280x900) and zero page errors
            for w, h in ((390, 844), (1280, 900)):
                send("Emulation.setDeviceMetricsOverride", {
                    "width": w, "height": h, "deviceScaleFactor": 1, "mobile": w < 600,
                }, ses)
                time.sleep(0.2)
                ok = ev("document.documentElement.scrollWidth <= window.innerWidth", ses)
                assert ok is True, f"Horizontal overflow at {w}x{h}"
            assert not page_errors, page_errors
            print("PASS auth-ui: responsive 390/1280px OK & zero JS errors")
    finally:
        stop.set()
        server.terminate()
        chrome.terminate()
        for proc in (server, chrome):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if os.path.exists(rules_tmp):
            os.remove(rules_tmp)
        shutil.rmtree(PROFILE, ignore_errors=True)


if __name__ == "__main__":
    main()
