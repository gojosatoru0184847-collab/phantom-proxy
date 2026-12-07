#!/usr/bin/env python3
"""Smoke test lengkap dengan server aplikasi dan upstream echo loopback."""
import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
COUNT = 0


def expect(condition, message):
    global COUNT
    if not condition:
        raise AssertionError(message)
    COUNT += 1
    print('PASS ' + message, flush=True)


class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        sock.sendto(payload, self.client_address)


class TCPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                break
            self.request.sendall(data)


class TCPEchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def unused_ports():
    tcp1 = socket.socket()
    tcp2 = socket.socket()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for sock in (tcp1, tcp2, udp):
            sock.bind(('127.0.0.1', 0))
        return tuple(sock.getsockname()[1] for sock in (tcp1, tcp2, udp))
    finally:
        for sock in (tcp1, tcp2, udp):
            sock.close()


def suite(runtime):
    if runtime == 'node' and not shutil.which('node'):
        raise RuntimeError('Node.js diperlukan untuk --runtime node/both')
    upstream_udp = socketserver.UDPServer(('127.0.0.1', 0), UDPEcho)
    upstream_udp.max_packet_size = 65536
    upstream_tcp = TCPEchoServer(('127.0.0.1', 0), TCPEcho)
    for server in (upstream_udp, upstream_tcp):
        threading.Thread(
            target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
    http_port, tcp_port, udp_port = unused_ports()
    secret = 'smoke-key-phantom'
    env = dict(os.environ, BIND_HOST='127.0.0.1', HTTP_PORT=str(http_port),
               UDP_PORT=str(udp_port), TCP_PORT=str(tcp_port),
               RELAY_HOST='127.0.0.1', RELAY_UDP=str(upstream_udp.server_address[1]),
               RELAY_TCP=str(upstream_tcp.server_address[1]), API_SECRET=secret,
               IDLE_TIMEOUT_MS='900', MAX_SESSIONS='64', LOG_LEVEL='warn',
               HAPP_CONFIG='Server/happ.json', PYTHONDONTWRITEBYTECODE='1')
    log_file = tempfile.TemporaryFile(mode='w+b')
    command = ['bash', str(ROOT / 'start.sh'), runtime]
    process = subprocess.Popen(command, cwd=tempfile.gettempdir(), env=env,
                               stdout=log_file, stderr=log_file)
    event_conn = event_response = None

    def request(route, method='GET', value=None, key=secret, raw=None, content_type='application/json'):
        conn = http.client.HTTPConnection('127.0.0.1', http_port, timeout=4)
        headers = {}
        if key is not None:
            headers['X-Api-Key'] = key
        body = raw
        if value is not None:
            body = json.dumps(value).encode()
        if body is not None:
            headers['Content-Type'] = content_type
        try:
            conn.request(method, route, body=body, headers=headers)
            response = conn.getresponse()
            content = response.read()
            if response.getheader('Content-Type', '').startswith('application/json') and content:
                content = json.loads(content)
            return response.status, content
        finally:
            conn.close()

    def event():
        event_name, lines = 'message', []
        while True:
            line = event_response.readline()
            if not line:
                raise AssertionError('SSE terputus sebelum event')
            line = line.decode().rstrip('\r\n')
            if not line:
                if lines:
                    return event_name, json.loads('\n'.join(lines))
                continue
            if line.startswith('event: '):
                event_name = line[7:]
            if line.startswith('data: '):
                lines.append(line[6:])

    try:
        deadline = time.monotonic() + 8
        while True:
            if process.poll() is not None:
                raise RuntimeError('Server terhenti semasa startup')
            try:
                code, health = request('/api/v1/health')
                if code == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError('Server tidak bersedia dalam 8 saat')
            time.sleep(0.05)
        print('\nRuntime: ' + runtime, flush=True)
        expect(health['status'] == 'ok' and health['runtime'] in ('nodejs', 'python'),
               'server dilancarkan dari luar direktori projek')
        for route, fragment in [
            ('/', b'VOLT / CONSOLE'), ('/dashboard', b'features-list'),
            ('/login', b'auth-form'), ('/style.css', b'--accent:'),
            ('/app.js', b'connectEvents'), ('/login.js', b'VoltAuth'),
        ]:
            code, body = request(route)
            expect(code == 200 and fragment in body, 'asset ' + route)
        code, spec = request('/api/openapi.json')
        expect(code == 200 and '/api/v1/features' in spec['paths'], 'dokumen OpenAPI')
        code, session = request('/api/v1/session', key=None)
        expect(code == 200 and session['auth_required'] is True, 'status auth')
        for key in (None, '', 'x', 'x' * len(secret), 'x' * 1024):
            code, _ = request('/api/v1/stats', key=key)
            expect(code == 401, 'API key salah ditolak: panjang ' + str(len(key or '')))
        expect(request('/api/v1/health?probe=1')[0] == 200, 'server kekal hidup dan query route disokong')
        code, features = request('/api/v1/features')
        expect(code == 200 and len(features['features']) == 13 and features['state_only'] is True,
               '13 status feature')
        expect(request('/api/v1/features', 'POST', {'feature': 'moco', 'enabled': True})[0] == 200,
               'toggle ON')
        expect(request('/api/v1/features')[1]['features']['moco'] is True, 'status ON dibaca semula')
        invalid = [
            [], 'text', 123, {'feature': 'missing', 'enabled': True},
            {'feature': '__proto__', 'enabled': True},
            {'feature': ['moco'], 'enabled': True},
            {'feature': 'moco', 'enabled': 'true'},
            {'feature': 'moco', 'enabled': 1},
        ]
        for value in invalid:
            expect(request('/api/v1/features', 'POST', value)[0] == 400,
                   'JSON tidak sah ditolak: ' + repr(value))
        expect(request('/api/v1/features', 'POST', raw=b'null')[0] == 400, 'null ditolak')
        expect(request('/api/v1/features', 'POST', raw=b'{')[0] == 400, 'JSON rosak ditolak')
        expect(request('/api/v1/features', 'POST', raw=b'x' * 9000)[0] == 413, 'body besar ditolak')
        expect(request('/api/v1/features', 'POST', raw=b'{}', content_type='text/plain')[0] == 415,
               'Content-Type tidak sah ditolak')
        expect(request('/not-found')[0] == 404, 'route tidak wujud')
        expect(request('/api/v1/features', 'OPTIONS', key=None)[0] == 204, 'CORS preflight')
        code, captures = request('/api/v1/captures')
        expect(code == 200 and len(captures['captures']) == 13 and
               all(item['bytes'] > 0 and item['synthetic'] for item in captures['captures']),
               'semua dataset asal tersedia')
        code, config = request('/api/v1/happ/config')
        expect(code == 200 and config == json.loads((ROOT / 'Server/happ.json').read_text()),
               'config asal dibaca')
        event_conn = http.client.HTTPConnection('127.0.0.1', http_port, timeout=4)
        event_conn.request('GET', '/api/v1/events')
        event_response = event_conn.getresponse()
        expect(event_response.status == 200 and event()[1]['connected'], 'SSE bersambung')
        request('/api/v1/features', 'POST', {'feature': 'aimbot', 'enabled': True})
        name, data = event()
        expect(name == 'feature' and data == {'feature': 'aimbot', 'enabled': True},
               'event toggle SSE diterima')
        code, reset = request('/api/v1/features', 'DELETE')
        name, data = event()
        expect(code == 200 and all(value is False for value in reset['features'].values()) and
               name == 'reset' and all(value is False for value in data['features'].values()),
               'reset API dan SSE')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
            first.settimeout(3)
            second.settimeout(3)
            first.sendto(b'client-A', ('127.0.0.1', udp_port))
            expect(first.recvfrom(65536)[0] == b'client-A', 'relay UDP pergi balik A')
            second.sendto(b'client-B', ('127.0.0.1', udp_port))
            expect(second.recvfrom(65536)[0] == b'client-B', 'relay UDP pergi balik B')
            first.settimeout(0.15)
            try:
                first.recvfrom(65536)
                raise AssertionError('Balasan B bocor kepada A')
            except socket.timeout:
                expect(True, 'balasan UDP diasingkan antara klien')
            first.settimeout(3)
            payload = bytes(range(256)) * 200
            first.sendto(payload, ('127.0.0.1', udp_port))
            expect(first.recvfrom(65536)[0] == payload, 'relay UDP binari 51200 byte')
        payload = bytes(range(256)) * 800
        with socket.create_connection(('127.0.0.1', tcp_port), timeout=3) as client:
            client.settimeout(3)
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        expect(b''.join(chunks) == payload, 'relay TCP binari 204800 byte dengan half-close')
        deadline = time.monotonic() + 4
        while True:
            code, stats = request('/api/v1/stats')
            if stats['connections'] == 0 or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        expect(code == 200 and stats['connections'] == 0, 'cleanup dan timeout sesi')
        expect(stats['udp_rx'] >= 3 and stats['udp_tx'] >= 6 and
               stats['tcp_rx'] == len(payload) and stats['tcp_tx'] == len(payload),
               'statistik trafik sebenar')
        process.terminate()
        expect(process.wait(timeout=5) == 0, 'SIGTERM bersih dengan SSE aktif')
        invalid_env = dict(env, HTTP_PORT='0')
        rejected = subprocess.run(command, env=invalid_env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=5)
        expect(rejected.returncode != 0 and b'HTTP_PORT' in rejected.stdout,
               'konfigurasi port salah dihentikan dengan mesej jelas')
        # Jalankan sekali lagi tanpa API key untuk konfigurasi default.
        public_env = dict(env, API_SECRET='')
        public = subprocess.Popen(command, env=public_env, stdout=log_file, stderr=log_file)
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    if request('/api/v1/stats', key=None)[0] == 200:
                        break
                except (OSError, http.client.HTTPException):
                    pass
                if time.monotonic() >= deadline or public.poll() is not None:
                    raise AssertionError('Konfigurasi tanpa key gagal startup')
                time.sleep(0.05)
            expect(request('/api/v1/features', 'POST',
                           {'feature': 'speed', 'enabled': True}, key=None)[0] == 200,
                   'konfigurasi tanpa API key berjalan')
        finally:
            public.terminate()
            public.wait(timeout=5)
    except Exception:
        log_file.seek(0)
        print(log_file.read().decode(errors='replace'), file=sys.stderr)
        raise
    finally:
        if event_response:
            event_response.close()
        if event_conn:
            event_conn.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        log_file.close()
        for server in (upstream_udp, upstream_tcp):
            server.shutdown()
            server.server_close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', choices=('node', 'python', 'both'), default='both')
    args = parser.parse_args()
    failed = False
    for runtime in (('node', 'python') if args.runtime == 'both' else (args.runtime,)):
        try:
            suite(runtime)
        except Exception as error:
            print('FAIL %s: %s' % (runtime, error), file=sys.stderr)
            failed = True
    print('\n%d semakan lulus; status=%s' % (COUNT, 'GAGAL' if failed else 'LULUS'))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
