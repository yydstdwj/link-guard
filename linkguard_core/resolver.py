# -*- coding: utf-8 -*-
"""短链接展开（可选功能，默认关闭，v1.1.0 新增）

只用标准库。对短链接服务发起请求，逐跳读取 Location 头，**不读取网页正文、不执行任何内容**。
安全措施：
  - 只对 http/https 生效，最多 5 跳，每跳有超时（默认 3 秒）；
  - 解析出的 IP 若是内网/本机/链路本地地址一律拒绝（防止被当成探测内网的跳板）；
  - 任何失败都只返回 None，绝不抛异常、绝不影响群里的其他功能。
"""
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlsplit

MAX_HOPS = 5


def _is_public_host(host, allow_private=False):
    if allow_private:
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except Exception:
            return False
        if not ip.is_global:
            return False
    return True


def _one_hop(url, timeout, allow_private):
    sp = urlsplit(url)
    if sp.scheme not in ('http', 'https') or not sp.hostname:
        return None, 'bad-scheme'
    if not _is_public_host(sp.hostname, allow_private):
        return None, 'blocked-private'
    port = sp.port or (443 if sp.scheme == 'https' else 80)
    path = (sp.path or '/') + ('?' + sp.query if sp.query else '')
    conn = None
    try:
        if sp.scheme == 'https':
            conn = http.client.HTTPSConnection(sp.hostname, port, timeout=timeout, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(sp.hostname, port, timeout=timeout)
        conn.request('HEAD', path, headers={'User-Agent': 'Mozilla/5.0 (link-guard)', 'Accept': '*/*', 'Connection': 'close'})
        resp = conn.getresponse()
        loc = resp.getheader('Location')
        status = resp.status
        if status in (405, 501) or (status >= 400 and not loc):
            conn.close()
            conn = http.client.HTTPSConnection(sp.hostname, port, timeout=timeout, context=ssl.create_default_context()) if sp.scheme == 'https' \
                else http.client.HTTPConnection(sp.hostname, port, timeout=timeout)
            conn.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (link-guard)', 'Range': 'bytes=0-0', 'Connection': 'close'})
            resp = conn.getresponse()
            loc = resp.getheader('Location')
            status = resp.status
        if 300 <= status < 400 and loc:
            return urljoin(url, loc), None
        return None, 'no-redirect'
    except Exception as e:  # noqa
        return None, type(e).__name__
    finally:
        try:
            if conn:
                conn.close()
        except Exception:
            pass


def resolve_redirects(url, timeout=3.0, max_hops=MAX_HOPS, allow_private=False):
    """展开重定向链。返回 {'final': 最终地址或None, 'chain': [...], 'error': 错误或None}。永不抛异常。"""
    chain = [url]
    try:
        timeout = max(0.5, min(float(timeout), 10.0))
        cur = url
        for _ in range(max(1, min(int(max_hops), MAX_HOPS))):
            nxt, err = _one_hop(cur, timeout, allow_private)
            if not nxt:
                return {'final': cur if len(chain) > 1 else None, 'chain': chain, 'error': err if len(chain) == 1 or err not in ('no-redirect',) else None}
            if nxt in chain:
                return {'final': cur, 'chain': chain, 'error': 'loop'}
            chain.append(nxt)
            cur = nxt
        return {'final': cur, 'chain': chain, 'error': 'too-many-hops'}
    except Exception as e:  # noqa
        return {'final': None, 'chain': chain, 'error': type(e).__name__}
