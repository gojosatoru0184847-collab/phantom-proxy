#!/usr/bin/env python3
"""Ujian UI pilihan; memerlukan Playwright dan Chromium yang sudah dipasang."""
import argparse
import http.client
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]


def ports():
    sockets = [socket.socket(), socket.socket(), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)]
    try:
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', choices=('node', 'python'), default='node')
    parser.add_argument('--chromium', default=None)
    args = parser.parse_args()
    http_port, tcp_port, udp_port = ports()
    secret = 'ui-smoke-key'
    env = dict(os.environ, BIND_HOST='127.0.0.1', HTTP_PORT=str(http_port),
               TCP_PORT=str(tcp_port), UDP_PORT=str(udp_port), API_SECRET=secret,
               LOG_LEVEL='warn', PYTHONDONTWRITEBYTECODE='1')
    logs = tempfile.TemporaryFile()
    server = subprocess.Popen(['bash', str(ROOT / 'start.sh'), args.runtime],
                              cwd=tempfile.gettempdir(), env=env, stdout=logs, stderr=logs)
    try:
        deadline = time.monotonic() + 8
        while True:
            conn = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
            try:
                conn.request('GET', '/api/v1/health')
                if conn.getresponse().status == 200:
                    break
            except OSError:
                pass
            finally:
                conn.close()
            if server.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('Server UI gagal startup')
            time.sleep(0.05)
        with sync_playwright() as playwright:
            options = {'headless': True, 'args': ['--no-sandbox']}
            executable = args.chromium
            if not executable and not Path(playwright.chromium.executable_path).is_file():
                executable = shutil.which('chromium')
            if executable:
                options['executable_path'] = executable
            browser = playwright.chromium.launch(**options)
            context = browser.new_context(viewport={'width': 390, 'height': 844})
            page = context.new_page()
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto('http://127.0.0.1:%d/' % http_port)
            expect(page.locator('.feat-row')).to_have_count(13)
            expect(page.locator('#conn-badge')).to_have_text('online')
            expect(page.locator('#auth-status')).to_contain_text('Masukkan API key')
            print('PASS UI mobile: 13 feature dan sambungan SSE', flush=True)
            moco = page.locator('.tog[aria-label="moco"] input')
            page.locator('.tog[aria-label="moco"]').click()
            expect(page.locator('#log-box')).to_contain_text('unauthorized')
            expect(moco).not_to_be_checked()
            print('PASS UI: key kosong ditolak dan toggle dipulihkan', flush=True)
            page.locator('#api-key').fill(secret)
            page.locator('#auth-form button').click()
            expect(page.locator('#auth-status')).to_have_text('API disambungkan.')
            expect(page.locator('#cfg-box')).to_contain_text('inbounds')
            print('PASS UI: API key mengaktifkan stats dan config', flush=True)
            observer = context.new_page()
            observer.on('pageerror', lambda error: errors.append(str(error)))
            observer.goto('http://127.0.0.1:%d/' % http_port)
            expect(observer.locator('.feat-row')).to_have_count(13)
            page.locator('.tog[aria-label="moco"]').click()
            expect(moco).to_be_checked()
            expect(observer.locator('.tog[aria-label="moco"] input')).to_be_checked()
            print('PASS UI: toggle dan SSE pada tab kedua', flush=True)
            page.reload()
            expect(page.locator('#api-key')).to_have_value(secret)
            expect(page.locator('#auth-status')).to_have_text('API disambungkan.')
            expect(page.locator('.tog[aria-label="moco"] input')).to_be_checked()
            print('PASS UI: key sesi dan status server selepas reload', flush=True)
            page.locator('#btn-reset').click()
            expect(page.locator('.tog input:checked')).to_have_count(0)
            expect(observer.locator('.tog input:checked')).to_have_count(0)
            expect(page.locator('.feat-sub').filter(has_text='KiB')).to_have_count(13)
            print('PASS UI: reset dan metadata kekal', flush=True)
            for width, height in ((390, 844), (1280, 900)):
                page.set_viewport_size({'width': width, 'height': height})
                if not page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'):
                    raise AssertionError('Overflow mendatar pada lebar %d' % width)
            if errors:
                raise AssertionError('JavaScript errors: ' + repr(errors))
            print('PASS UI: layout 390/1280px dan tiada ralat JavaScript', flush=True)
            browser.close()
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=5)
        logs.close()


if __name__ == '__main__':
    main()
