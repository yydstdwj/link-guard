# -*- coding: utf-8 -*-
"""用 Chrome DevTools 协议把本地 HTML 打印成 PDF（只用 Python 标准库）。
比 chrome --print-to-pdf 命令行更稳：部分 Chrome 版本的命令行打印会卡住。"""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit


class _WS:
    def __init__(self, url):
        u = urlsplit(url)
        self.s = socket.create_connection((u.hostname, u.port), timeout=60)
        key = base64.b64encode(os.urandom(16)).decode()
        req = ('GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
               'Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n') % (u.path, u.hostname, u.port, key)
        self.s.sendall(req.encode())
        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = self.s.recv(4096)
            if not chunk:
                raise IOError('websocket handshake failed')
            buf += chunk
        if b' 101 ' not in buf.split(b'\r\n', 1)[0]:
            raise IOError('websocket handshake failed: %r' % buf[:100])
        self.rest = buf.split(b'\r\n\r\n', 1)[1]

    def _read(self, n):
        while len(self.rest) < n:
            chunk = self.s.recv(1 << 16)
            if not chunk:
                raise IOError('websocket closed')
            self.rest += chunk
        d, self.rest = self.rest[:n], self.rest[n:]
        return d

    def send(self, text):
        data = text.encode('utf-8')
        n = len(data)
        head = b'\x81' + (bytes([0x80 | n]) if n < 126 else (b'\xfe' + struct.pack('>H', n) if n < 65536 else b'\xff' + struct.pack('>Q', n)))
        mask = os.urandom(4)
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        msg = b''
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7f
            if n == 126:
                n = struct.unpack('>H', self._read(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self._read(8))[0]
            payload = self._read(n)
            op = b1 & 0x0f
            if op in (0x1, 0x0, 0x2):
                msg += payload
                if b1 & 0x80:
                    return msg.decode('utf-8')
            elif op == 0x8:
                raise IOError('websocket closed')


def html_to_pdf(browser, html_path, pdf_path, timeout=60):
    prof = tempfile.mkdtemp()
    proc = subprocess.Popen([browser, '--headless=new', '--no-sandbox', '--disable-gpu', '--user-data-dir=' + prof, '--remote-debugging-port=0',
                             '--allow-file-access-from-files', 'about:blank'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        port_file = os.path.join(prof, 'DevToolsActivePort')
        t0 = time.time()
        while not (os.path.exists(port_file) and open(port_file).read().strip()):
            if time.time() - t0 > timeout:
                raise RuntimeError('Chrome 没有启动')
            time.sleep(0.2)
        port = int(open(port_file).read().split()[0])
        pages = []
        while not pages:
            pages = [p for p in json.load(urllib.request.urlopen('http://127.0.0.1:%d/json/list' % port, timeout=10)) if p.get('type') == 'page']
            time.sleep(0.1)
        ws = _WS(pages[0]['webSocketDebuggerUrl'])
        seq = [0]

        def call(method, params=None, wait_event=None):
            seq[0] += 1
            my = seq[0]
            ws.send(json.dumps({'id': my, 'method': method, 'params': params or {}}))
            res = None
            while True:
                m = json.loads(ws.recv())
                if m.get('id') == my:
                    if 'error' in m:
                        raise RuntimeError(m['error'])
                    res = m.get('result')
                    if not wait_event:
                        return res
                if wait_event and m.get('method') == wait_event and res is not None:
                    return res
                if wait_event and m.get('method') == wait_event:
                    wait_event = None  # 事件先到，等结果
                    if res is not None:
                        return res

        call('Page.enable')
        call('Page.navigate', {'url': 'file://' + os.path.abspath(html_path)}, wait_event='Page.loadEventFired')
        time.sleep(0.8)  # 等字体和脚本渲染
        r = call('Page.printToPDF', {'printBackground': True, 'preferCSSPageSize': True, 'displayHeaderFooter': False})
        with open(pdf_path, 'wb') as f:
            f.write(base64.b64decode(r['data']))
    finally:
        proc.kill()
        proc.wait()
        shutil.rmtree(prof, ignore_errors=True)
