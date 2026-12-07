#!/usr/bin/env python3
"""VOLT/Phantom Python runtime, Python >= 3.8, standard library sahaja."""
import hmac
import json
import logging
import os
from pathlib import Path
import queue
import re
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from Wire.relay import UDPRelay, TCPRelay


def configuration():
    env_file = ROOT / '.env'
    if env_file.exists():
        for line in env_file.read_text(encoding='utf-8').splitlines():
            match = re.match(r'^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$', line)
            if not match or match[1] in os.environ:
                continue
            value = match[2]
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            os.environ[match[1]] = value

    def integer(name, default, maximum=65535):
        raw = os.getenv(name, str(default))
        if not re.fullmatch(r'[0-9]+', raw) or not 1 <= int(raw) <= maximum:
            raise ValueError('%s mesti integer antara 1 dan %d' % (name, maximum))
        return int(raw)

    cfg = {
        'host': os.getenv('BIND_HOST') or '0.0.0.0',
        'http_port': integer('HTTP_PORT', 8080),
        'udp_port': integer('UDP_PORT', 9001),
        'tcp_port': integer('TCP_PORT', 9002),
        'relay_host': os.getenv('RELAY_HOST') or '127.0.0.1',
        'relay_udp': integer('RELAY_UDP', 10001),
        'relay_tcp': integer('RELAY_TCP', 10002),
        'secret': os.getenv('API_SECRET', ''),
        'idle_s': integer('IDLE_TIMEOUT_MS', 30000, 3600000) / 1000,
        'max_sessions': integer('MAX_SESSIONS', 512, 10000),
        'happ_path': ROOT / (os.getenv('HAPP_CONFIG') or 'Server/happ.json'),
    }
    if cfg['http_port'] == cfg['tcp_port']:
        raise ValueError('HTTP_PORT dan TCP_PORT mesti berbeza')
    return cfg


ASSETS = {
    '/': ('Frontend/index.html', 'text/html; charset=utf-8'),
    '/index.html': ('Frontend/index.html', 'text/html; charset=utf-8'),
    '/dashboard': ('Frontend/index.html', 'text/html; charset=utf-8'),
    '/login': ('Frontend/index.html', 'text/html; charset=utf-8'),
    '/style.css': ('Frontend/style.css', 'text/css; charset=utf-8'),
    '/app.js': ('Dashboard/app.js', 'text/javascript; charset=utf-8'),
    '/login.js': ('Login/browser.js', 'text/javascript; charset=utf-8'),
    '/api/openapi.json': ('Api/openapi.json', 'application/json; charset=utf-8'),
}


class PayloadError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class Application:
    def __init__(self, cfg):
        self.cfg = cfg
        self.names = json.loads((ROOT / 'Features/features.json').read_text())
        for filename in {item[0] for item in ASSETS.values()} | {
                'Udp/udp_%s.txt' % name for name in self.names}:
            if not (ROOT / filename).is_file():
                raise ValueError('Fail diperlukan: ' + filename)
        self.features = dict.fromkeys(self.names, False)
        self.feature_lock = threading.Lock()
        self.stats = dict(udp_rx=0, udp_tx=0, tcp_rx=0, tcp_tx=0,
                          http_req=0, start=int(time.time() * 1000))
        self.stats_lock = threading.Lock()
        self.subscribers = set()
        self.event_lock = threading.Lock()
        self.stop = threading.Event()
        self.log = logging.getLogger('volt')
        self.udp = self.tcp = None

    def inc(self, key, amount=1):
        with self.stats_lock:
            self.stats[key] += amount

    def snapshot(self):
        with self.feature_lock:
            return dict(self.features)

    def connections(self):
        return (self.udp.count() if self.udp else 0) + (self.tcp.count() if self.tcp else 0)

    def broadcast(self, event, data):
        message = ('event: %s\ndata: %s\n\n' % (event, json.dumps(data))).encode()
        with self.event_lock:
            for subscriber in list(self.subscribers):
                try:
                    subscriber.put_nowait(message)
                except queue.Full:
                    self.subscribers.discard(subscriber)


class API(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    @property
    def app(self):
        return self.server.app

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, fmt, *args):
        self.app.log.debug(fmt, *args)

    def send_data(self, status, value, content_type='application/json; charset=utf-8'):
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Connection', 'close')
        self.close_connection = True
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def auth(self):
        secret = self.app.cfg['secret']
        if not secret or hmac.compare_digest(
                self.headers.get('X-Api-Key', '').encode(), secret.encode()):
            return True
        self.send_data(401, {'error': 'unauthorized'})
        return False

    def read_json(self):
        if self.headers.get('Transfer-Encoding'):
            raise PayloadError('content_length_required')
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise PayloadError('invalid_length')
        if length > 8192:
            raise PayloadError('too_large', 413)
        if length <= 0:
            raise PayloadError('bad_json')
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise PayloadError('incomplete_body')
        try:
            return json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise PayloadError('bad_json')

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header('Content-Length', '0')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type,X-Api-Key')
        self.end_headers()

    def do_GET(self):
        self.app.inc('http_req')
        route = urlsplit(self.path).path
        if route in ASSETS:
            filename, content_type = ASSETS[route]
            try:
                return self.send_data(200, (ROOT / filename).read_bytes(), content_type)
            except OSError:
                return self.send_data(404, {'error': 'asset_not_found'})
        if route == '/favicon.ico':
            return self.send_data(204, b'')
        if route == '/api/v1/session':
            return self.send_data(200, {'auth_required': bool(self.app.cfg['secret'])})
        if route == '/api/v1/health':
            cfg = self.app.cfg
            return self.send_data(200, {
                'status': 'ok', 'mode': 'proxy', 'runtime': 'python',
                'uptime_s': int((time.time() * 1000 - self.app.stats['start']) / 1000),
                'connections': self.app.connections(),
                'relay': {'host': cfg['relay_host'], 'udp': cfg['relay_udp'], 'tcp': cfg['relay_tcp']},
            })
        if route == '/api/v1/stats':
            if not self.auth():
                return
            with self.app.stats_lock:
                stats = dict(self.app.stats)
            stats['uptime_s'] = int((time.time() * 1000 - stats['start']) / 1000)
            stats['connections'] = self.app.connections()
            return self.send_data(200, stats)
        if route == '/api/v1/features':
            return self.send_data(200, {
                'mode': 'proxy', 'state_only': True, 'features': self.app.snapshot()})
        if route == '/api/v1/captures':
            captures = [{
                'feature': name, 'file': 'udp_%s.txt' % name, 'synthetic': True,
                'bytes': (ROOT / 'Udp' / ('udp_%s.txt' % name)).stat().st_size,
            } for name in self.app.names]
            return self.send_data(200, {'mode': 'proxy', 'captures': captures})
        if route == '/api/v1/happ/config':
            if not self.auth():
                return
            try:
                config = json.loads(self.app.cfg['happ_path'].read_text())
            except (OSError, ValueError):
                return self.send_data(404, {'error': 'config_not_found'})
            return self.send_data(200, config)
        if route == '/api/v1/events':
            return self.events()
        return self.send_data(404, {'error': 'not_found'})

    def events(self):
        subscriber = queue.Queue(maxsize=64)
        with self.app.event_lock:
            self.app.subscribers.add(subscriber)
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Connection', 'keep-alive')
            self.send_header('X-Accel-Buffering', 'no')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(('data: %s\n\n' % json.dumps({
                'connected': True, 'features': self.app.snapshot()})).encode())
            self.wfile.flush()
            while not self.app.stop.is_set():
                try:
                    message = subscriber.get(timeout=15)
                except queue.Empty:
                    message = b': ping\n\n'
                if message is None:
                    break
                self.wfile.write(message)
                self.wfile.flush()
        except (OSError, ValueError):
            pass
        finally:
            self.close_connection = True
            with self.app.event_lock:
                self.app.subscribers.discard(subscriber)

    def do_POST(self):
        self.app.inc('http_req')
        if urlsplit(self.path).path != '/api/v1/features':
            return self.send_data(404, {'error': 'not_found'})
        if not self.auth():
            return
        if self.headers.get('Content-Type', '').split(';')[0].strip().lower() != 'application/json':
            return self.send_data(415, {'error': 'json_required'})
        try:
            data = self.read_json()
        except PayloadError as error:
            return self.send_data(error.status, {'error': str(error)})
        except OSError:
            return self.send_data(400, {'error': 'incomplete_body'})
        if not isinstance(data, dict):
            return self.send_data(400, {'error': 'invalid_feature_or_enabled'})
        name, enabled = data.get('feature'), data.get('enabled')
        if not isinstance(name, str) or name not in self.app.features or type(enabled) is not bool:
            return self.send_data(400, {'error': 'invalid_feature_or_enabled'})
        with self.app.feature_lock:
            self.app.features[name] = enabled
        self.app.broadcast('feature', {'feature': name, 'enabled': enabled})
        return self.send_data(200, {'mode': 'proxy', 'feature': name, 'enabled': enabled})

    def do_DELETE(self):
        self.app.inc('http_req')
        if urlsplit(self.path).path != '/api/v1/features':
            return self.send_data(404, {'error': 'not_found'})
        if not self.auth():
            return
        with self.app.feature_lock:
            for name in self.app.names:
                self.app.features[name] = False
            snapshot = dict(self.app.features)
        self.app.broadcast('reset', {'features': snapshot})
        return self.send_data(200, {'mode': 'proxy', 'features': snapshot})


def main():
    cfg = configuration()
    logging.basicConfig(
        level=getattr(logging, os.getenv('LOG_LEVEL', 'INFO').upper(), logging.INFO),
        format='[%(asctime)s] [%(levelname)s] %(message)s')
    app = Application(cfg)
    http = tcp = udp = None
    threads = []
    try:
        udp = app.udp = UDPRelay(cfg, app.inc, app.log, app.stop)
        tcp = app.tcp = TCPRelay(cfg, app.inc, app.log, app.stop)
        http = ThreadingHTTPServer((cfg['host'], cfg['http_port']), API)
        http.daemon_threads = True
        http.app = app
        udp.thread.start()
        for server in (tcp, http):
            thread = threading.Thread(
                target=server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
            thread.start()
            threads.append((server, thread))
        app.log.info('HTTP http://%s:%d', cfg['host'], cfg['http_port'])
        app.log.info('UDP :%d -> %s:%d', cfg['udp_port'], cfg['relay_host'], cfg['relay_udp'])
        app.log.info('TCP :%d -> %s:%d', cfg['tcp_port'], cfg['relay_host'], cfg['relay_tcp'])
        signal.signal(signal.SIGTERM, lambda *_: app.stop.set())
        signal.signal(signal.SIGINT, lambda *_: app.stop.set())
        app.stop.wait()
    finally:
        app.stop.set()
        with app.event_lock:
            for subscriber in app.subscribers:
                try:
                    subscriber.put_nowait(None)
                except queue.Full:
                    pass
        if tcp:
            tcp.close_clients()
        for server, thread in threads:
            server.shutdown()
            thread.join(timeout=2)
        for server in (tcp, http):
            if server:
                server.server_close()
        if udp:
            udp.close()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        print('Startup error: ' + str(error), file=sys.stderr)
        sys.exit(1)
