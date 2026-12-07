"""Relay Python: sesi UDP berasingan dan TCP dengan sokongan half-close."""
import selectors
import socket
import socketserver
import threading
import time


class UDPRelay:
    def __init__(self, cfg, inc, log, stop):
        self.cfg, self.inc, self.log, self.stop = cfg, inc, log, stop
        self.target = (socket.gethostbyname(cfg['relay_host']), cfg['relay_udp'])
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((cfg['host'], cfg['udp_port']))
        self.socket.setblocking(False)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.socket, selectors.EVENT_READ, None)
        self.sessions = {}
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def count(self):
        with self.lock:
            return len(self.sessions)

    def remove(self, address):
        with self.lock:
            session = self.sessions.pop(address, None)
        if session:
            self.selector.unregister(session['socket'])
            session['socket'].close()

    def run(self):
        try:
            while not self.stop.is_set():
                for key, _ in self.selector.select(timeout=0.1):
                    if self.stop.is_set():
                        break
                    address = key.data
                    try:
                        if address is None:
                            data, address = self.socket.recvfrom(65536)
                            self.inc('udp_rx')
                            session = self.sessions.get(address)
                            if session is None:
                                if self.count() >= self.cfg['max_sessions']:
                                    continue
                                upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                                upstream.setblocking(False)
                                upstream.connect(self.target)
                                session = {'socket': upstream, 'last': time.monotonic()}
                                with self.lock:
                                    self.sessions[address] = session
                                self.selector.register(upstream, selectors.EVENT_READ, address)
                            session['last'] = time.monotonic()
                            session['socket'].send(data)
                            self.inc('udp_tx')
                        else:
                            data = key.fileobj.recv(65536)
                            session = self.sessions.get(address)
                            if session:
                                session['last'] = time.monotonic()
                                self.socket.sendto(data, address)
                                self.inc('udp_tx')
                    except BlockingIOError:
                        continue
                    except OSError as error:
                        self.log.warning('UDP: %s', error)
                        if address in self.sessions:
                            self.remove(address)
                now = time.monotonic()
                for address, session in list(self.sessions.items()):
                    if now - session['last'] >= self.cfg['idle_s']:
                        self.remove(address)
        finally:
            for address in list(self.sessions):
                self.remove(address)
            self.selector.close()
            self.socket.close()

    def close(self):
        if self.thread.ident is not None:
            self.thread.join(timeout=2)
        else:
            self.selector.close()
            self.socket.close()


class TCPRelay(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, cfg, inc, log, stop):
        self.cfg, self.inc, self.log, self.stop = cfg, inc, log, stop
        self.sessions = {}
        self.lock = threading.Lock()
        super().__init__((cfg['host'], cfg['tcp_port']), TCPHandler)

    def count(self):
        with self.lock:
            return len(self.sessions)

    def close_clients(self):
        with self.lock:
            sockets = [sock for pair in self.sessions.values() for sock in pair if sock]
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        client = self.request
        upstream = None
        with server.lock:
            if len(server.sessions) >= server.cfg['max_sessions']:
                return
            server.sessions[id(self)] = (client, None)
        try:
            upstream = socket.create_connection(
                (server.cfg['relay_host'], server.cfg['relay_tcp']),
                timeout=min(5, server.cfg['idle_s']))
            client.settimeout(server.cfg['idle_s'])
            upstream.settimeout(server.cfg['idle_s'])
            with server.lock:
                server.sessions[id(self)] = (client, upstream)
            selector = selectors.DefaultSelector()
            try:
                selector.register(client, selectors.EVENT_READ, (upstream, 'tcp_rx'))
                selector.register(upstream, selectors.EVENT_READ, (client, 'tcp_tx'))
                last = time.monotonic()
                while selector.get_map() and not server.stop.is_set():
                    if time.monotonic() - last > server.cfg['idle_s']:
                        break
                    for key, _ in selector.select(timeout=0.1):
                        destination, stat = key.data
                        data = key.fileobj.recv(65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            destination.shutdown(socket.SHUT_WR)
                            continue
                        destination.sendall(data)
                        server.inc(stat, len(data))
                        last = time.monotonic()
            finally:
                selector.close()
        except OSError as error:
            server.log.debug('TCP: %s', error)
        finally:
            for sock in (client, upstream):
                if sock:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    sock.close()
            with server.lock:
                server.sessions.pop(id(self), None)
