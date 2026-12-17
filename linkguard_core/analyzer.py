# -*- coding: utf-8 -*-
"""链接识别 + 钓鱼/诈骗研判（v1.1.0 新增）

对每条链接回答两个问题：
  ① 这是个什么东西（类型）；② 有没有风险（安全 / 注意 / 可疑 / 高危）以及为什么。

设计原则（沿用 v1.0.x）：
  1. 每条规则必须可解释，原因用一句老百姓看得懂的中文写出来；
  2. 只判链接，不判人；
  3. 默认完全离线、不联网、不抛异常；短链展开是可选功能（见 resolver.py）；
  4. v1.0.x 的域名打分（score.py）原样保留，作为底层信号之一，新规则只在其上叠加。
"""
import ipaddress
import re
import unicodedata
from urllib.parse import unquote

from .library import get_library, osa_distance, skeleton, strip_marks, KNOWN_TLDS
from .rules import CAT_WEIGHTS, HIGH_RISK_TLDS, PINYIN_BAIT, WEIGHTS
from .score import HINTS, build_context, score_domain, _reason_for

# ── 档位 ──────────────────────────────────────────────
# 注意：本插件一贯不使用“安全”二字做结论，所以最低档叫「未见异常」。
LEVELS = {
    'safe': '未见异常',
    'unknown': '无法判断',
    'notice': '注意',
    'suspicious': '可疑',
    'high': '高度可疑',
}
LEVEL_RANK = {'safe': 0, 'unknown': 0, 'notice': 0, 'suspicious': 1, 'high': 2}
_LEVEL_ORDER = ['safe', 'unknown', 'notice', 'suspicious', 'high']
ADVICE = dict(HINTS)
ADVICE['notice'] = '这类链接本身不一定有问题，但请留意上面的提示，别在陌生页面输入密码或付款。'
ADVICE['safe'] = '域名属于已收录的官方站点；仍请确认地址栏没有被替换，不要把验证码告诉任何人。'

URL_CLEAN_CUT_RE = re.compile(r'[\u3000-\u303f\uff00-\uffef]')
_CJK_RE = re.compile(r'[\u3400-\u4dbf\u4e00-\u9fff]')
_SCHEME_RE = re.compile(r'^([a-z][a-z0-9+.\-]*):', re.I)
_DOMAINISH_RE = re.compile(r'^(?:https?:)?(?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[:/?#]|$)', re.I)
_PCT_RE = re.compile(r'%[0-9a-fA-F]{2}')
_HOSTCHARS_RE = re.compile(r'^[a-z0-9.\-_]+$')
_TRAIL = '.,;:!?)]}>\'"'
_FW_DOT_RE = re.compile('([A-Za-z0-9-])[\u3002\uff0e\uff61](?=[A-Za-z0-9-])')  # 主机里的「。．｡」当作点（v2.2.0）
_HIDDEN_URL_RE = re.compile(r'https?:/{1,2}[^/\s]', re.I)
_INVIS_RE = re.compile('[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]')  # 零宽/方向控制等不可见字符（v2.2.0）
_GOOGLE_STYLE_KEYS = ('q', 'adurl', 'imgurl')  # 只在已知跳转页上当作跳转参数（google.com/url?q=）
MAX_ANALYZE_LEN = 2048


# ═════════════════════════════════════════════════════
#  一、解析
# ═════════════════════════════════════════════════════
def clean_url(raw):
    s = (raw or '').strip()
    s = s.strip('<>"\'` ')
    m0 = re.match(r'^([a-z][a-z0-9+.\-]*://)?([^/?#\\]*)', s, re.I)
    if m0 and _FW_DOT_RE.search(m0.group(0)):
        s = _FW_DOT_RE.sub(r'\1.', m0.group(0)) + s[m0.end():]
    # 先找到主机部分结束位置，再决定在哪里截断中文标点
    m = re.match(r'^([a-z][a-z0-9+.\-]*://)?([^/?#\\]*)', s, re.I)
    if m:
        head_end = m.end()
        auth = s[:head_end]
        rest = s[head_end:]
        cut = URL_CLEAN_CUT_RE.search(auth)
        if cut:
            return auth[:cut.start()].rstrip(_TRAIL)
        cut = URL_CLEAN_CUT_RE.search(rest) or None
        c2 = _CJK_RE.search(rest)
        idx = min([x.start() for x in (cut, c2) if x] or [len(rest)])
        s = auth + rest[:idx]
    return s.rstrip(_TRAIL)


def _v6(text):
    """与 Python 版本无关的 IPv6 解析（统一成 3.13 的行为：支持 %scope，IPv4 映射地址写成 ::ffff:a.b.c.d）。
    返回 (IPv6Address, 规范化字符串)；不合法抛 ValueError。"""
    addr, sep, scope = text.partition('%')
    if sep and (not scope or '%' in scope):
        raise ValueError('bad scope')
    a = ipaddress.IPv6Address(addr)
    m = a.ipv4_mapped
    s = ('::ffff:' + str(m)) if m is not None else str(a)
    return a, (s + '%' + scope if sep else s)


def _parse_ip(host):
    """返回 (规范化IP字符串, 种类)；非 IP 返回 (None, None)。识别十进制/十六进制/八进制等混淆写法。"""
    h = host.strip('[]')
    if h.endswith('.') and ':' not in host:
        h = h[:-1]  # 「8.8.8.8.」末尾的点浏览器照样能打开，不能因此漏判 IP
    if ':' in host or host.startswith('['):
        try:
            return str(ipaddress.IPv4Address(h)), 'ipv6'  # 与 ip_address() 一致：先按 IPv4 试
        except ValueError:
            pass
        try:
            return _v6(h)[1], 'ipv6'
        except ValueError:
            return None, None
    try:
        return str(ipaddress.ip_address(h)), 'ipv4'
    except ValueError:
        pass
    try:
        if re.fullmatch(r'\d{8,10}', h):
            n = int(h)
            if n <= 0xFFFFFFFF:
                return str(ipaddress.ip_address(n)), 'ipv4-int'
        if re.fullmatch(r'0x[0-9a-f]{1,8}', h, re.I):
            return str(ipaddress.ip_address(int(h, 16))), 'ipv4-hex'
        parts = h.split('.')
        if len(parts) == 4 and all(re.fullmatch(r'(0x[0-9a-f]+|0[0-7]*|\d+)', p, re.I) for p in parts):
            vals = []
            for p in parts:
                vals.append(int(p, 16) if p.lower().startswith('0x') else (int(p, 8) if (p.startswith('0') and len(p) > 1) else int(p)))
            if all(0 <= v <= 255 for v in vals) and any(p.lower().startswith('0x') or (p.startswith('0') and len(p) > 1) for p in parts):
                return '.'.join(str(v) for v in vals), 'ipv4-obf'
    except Exception:
        pass
    return None, None


def _parse_ip_short(host):
    """浏览器（WHATWG URL）也认的 1～3 段简写 IPv4：127.1、0x7f.1、192.168.1、1.2.3、017700000001。
    只在带 http(s):// 时调用（纯文本「1.2.3」多半是版本号）。返回规范化 IP 或 None。"""
    h = host.strip().lower()
    if h.endswith('.'):
        h = h[:-1]
    parts = h.split('.')
    if not 1 <= len(parts) <= 4:
        return None
    vals = []
    for p in parts:
        if re.fullmatch(r'0x[0-9a-f]*', p):
            vals.append(int(p[2:] or '0', 16))
        elif re.fullmatch(r'0[0-7]+', p):
            vals.append(int(p, 8))
        elif re.fullmatch(r'0|[1-9][0-9]*', p):
            vals.append(int(p))
        else:
            return None
    if any(v > 255 for v in vals[:-1]) or vals[-1] >= 256 ** (5 - len(vals)):
        return None
    n = vals[-1]
    for i, v in enumerate(vals[:-1]):
        n += v << (8 * (3 - i))
    return str(ipaddress.IPv4Address(n))


def _to_ascii_host(host):
    """把可能含中文/形近字的主机名转成 xn-- 形式；返回 (ascii_host, unicode_host, 是否出错)"""
    host = unicodedata.normalize('NFKC', host).replace('。', '.').replace('．', '.').replace('｡', '.').lower().strip('.')
    labels = host.split('.')
    out, uni, bad = [], [], False
    for lb in labels:
        if lb.isascii():
            out.append(lb)
            if lb.startswith('xn--'):
                try:
                    uni.append(lb.encode('ascii').decode('idna'))
                except Exception:
                    uni.append(lb)
            else:
                uni.append(lb)
        else:
            try:
                a = lb.encode('idna').decode('ascii')
            except Exception:
                a, bad = lb, True
            out.append(a)
            uni.append(lb)
    return '.'.join(out), '.'.join(uni), bad


def parse_link(raw):
    """把一段文本解析成结构化链接。任何输入都不抛异常。"""
    p = {'raw': raw or '', 'url': '', 'scheme': '', 'has_scheme': False, 'userinfo': '', 'host': '', 'host_unicode': '', 'port': '', 'path': '',
         'query': '', 'fragment': '', 'ip': None, 'ip_kind': None, 'backslash': False, 'idna_bad': False, 'invisible': False, 'orig_len': len(raw or '')}
    try:
        s = clean_url((raw or '')[:MAX_ANALYZE_LEN * 4])
        p['orig_len'] = len(s)
        s = s[:MAX_ANALYZE_LEN]
        p['url'] = s
        m = _SCHEME_RE.match(s)
        scheme = m.group(1).lower() if m else ''
        rest = s
        if scheme and not s[len(scheme) + 1:].startswith('//') and scheme not in ('http', 'https'):
            # javascript:xxx / data:xxx / tel:xxx 这类没有 // 的写法
            p['scheme'] = scheme
            p['has_scheme'] = True
            p['path'] = s[len(scheme) + 1:]
            return p
        if scheme:
            p['has_scheme'] = True
            rest = s[len(scheme) + 1:]
            rest = rest[2:] if rest.startswith('//') else rest.lstrip('/')
        else:
            scheme = 'http'
            rest = s.lstrip('/') if s.startswith('//') else s
        p['scheme'] = scheme
        if '\\' in rest.split('?', 1)[0].split('#', 1)[0]:
            p['backslash'] = True
        m = re.match(r'^([^/?#\\]*)(.*)$', rest, re.S)
        auth, tail = m.group(1), m.group(2).replace('\\', '/', 1) if m.group(2).startswith('\\') else m.group(2)
        if '@' in auth:
            p['userinfo'], auth = auth.rsplit('@', 1)
        host = auth
        if host.startswith('['):
            end = host.find(']')
            hostpart = host[:end + 1] if end > 0 else host
            port = host[end + 2:] if end > 0 and host[end + 1:end + 2] == ':' else ''
        elif host.count(':') == 1:
            hostpart, port = host.split(':')
        else:
            hostpart, port = host, ''
        p['port'] = port if port.isdigit() else ''
        if _INVIS_RE.search(hostpart):
            p['invisible'] = True
            hostpart = _INVIS_RE.sub('', hostpart)
        ip, kind = _parse_ip(hostpart)
        if not ip and p['has_scheme'] and scheme in ('http', 'https'):
            ip = _parse_ip_short(hostpart)
            kind = 'ipv4-obf' if ip else None
        if ip:
            p['ip'], p['ip_kind'], p['host'], p['host_unicode'] = ip, kind, ip, ip
        else:
            a, u, bad = _to_ascii_host(hostpart)
            p['host'], p['host_unicode'], p['idna_bad'] = a, u, bad
        q = tail
        frag = ''
        if '#' in q:
            q, frag = q.split('#', 1)
        qs = ''
        if '?' in q:
            q, qs = q.split('?', 1)
        p['path'], p['query'], p['fragment'] = q, qs, frag
    except Exception:
        pass
    return p


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '0.0.0.0/8',
    '::1/128', 'fc00::/7', 'fe80::/10')]


def _ip_class(ip):
    try:
        a = _v6(ip)[0] if ':' in ip else ipaddress.ip_address(ip)
        if a.version == 6 and a.ipv4_mapped is not None:
            a = a.ipv4_mapped  # ::ffff:127.0.0.1 也是本机
        if any(a in n for n in _PRIVATE_NETS if n.version == a.version):
            return 'private'
    except Exception:
        pass
    return 'public'


# ═════════════════════════════════════════════════════
#  二、规则
# ═════════════════════════════════════════════════════
class _Hits:
    """收集命中的规则：id -> (权重, 原因, 分组)。同一分组只取最高分，避免重复计分。"""

    def __init__(self):
        self.items = {}

    def add(self, rid, weight, reason, group=None):
        if rid not in self.items or self.items[rid][0] < weight:
            self.items[rid] = (weight, reason, group or rid)

    def total(self):
        by_group = {}
        for rid, (w, _r, g) in self.items.items():
            by_group[g] = max(by_group.get(g, 0), w)
        return sum(by_group.values())

    def reasons(self):
        # 同组只展示最高分那条；整体按权重倒序
        best = {}
        for rid, (w, r, g) in self.items.items():
            if g not in best or best[g][0] < w:
                best[g] = (w, r, rid)
        return [(w, r, rid) for w, r, rid in sorted(best.values(), key=lambda x: -x[0])]


_CC_SECOND = {'com', 'co', 'net', 'org', 'ne', 'or', 'ac', 'gr'}


def _cc_suffix(reg, sld):
    """reg 形如 google.co.uk / amazon.de / amazon.com.br：品牌名 + 国家后缀（非垃圾后缀）"""
    rest = reg.split('.')[1:]
    if not rest or reg.split('.')[0] != sld:
        return False
    lib = get_library()
    if rest[-1] in HIGH_RISK_TLDS or rest[-1] in lib.extra_risky_tlds or not re.fullmatch(r'[a-z]{2}', rest[-1]):
        return False
    return len(rest) == 1 or (len(rest) == 2 and rest[0] in _CC_SECOND)


def _bf(b, ch):
    return ch in (b.get('flags') or '')


def _pieces(label):
    out = [p for p in re.split(r'[^a-z0-9]+', label) if p]
    return out


# 拼音诱导词 PINYIN_BAIT（已知缺陷 #1 的补丁）：品牌短词和这些词用连字符拼在一起时才算品牌。词表在 data/rules.json


def _brand_matches(lib, host, reg, path_text):
    """在主机名里找品牌仿冒。返回按强度排序的命中列表。"""
    labels = host.split('.')
    reg_labels = reg.split('.')
    suffix_len = len(reg_labels) - 1
    # 注册主域的“名字”部分，以及子域名部分
    sld = reg_labels[0]
    sub_labels = labels[:len(labels) - len(reg_labels)]
    sld_is_hosted = reg != '.'.join(labels[-2:]) and len(reg_labels) > 2 and reg_labels[1:] and '.'.join(reg_labels[1:]) in lib.hosting
    found = []
    seen = set()
    bait = lib.bait
    bait_w = lib.bait_weak

    def check_piece(piece, where, whole_label):
        pieces_variants = [piece]
        nodig = re.sub(r'\d+', '', piece)
        if nodig and nodig != piece and len(nodig) >= 4:
            pieces_variants.append(nodig)
        for pv in pieces_variants:
            if len(pv) < 2:
                continue
            # 1) 精确命中
            b = lib.tokens.get(pv)
            if b and (len(pv) >= 4 or whole_label):
                key = (b['id'], 'exact', where)
                if key not in seen:
                    seen.add(key); found.append(('exact', b, pv, piece, where))
                continue
            if len(pv) < 4:
                continue
            # 2) 形近字骨架
            if not pv.isdigit():
                sk = skeleton(pv)
                hit = lib.skeletons.get(sk)
                if hit and hit[0] != pv and len(pv) >= 5:
                    key = (hit[1]['id'], 'homoglyph', where)
                    if key not in seen:
                        seen.add(key); found.append(('homoglyph', hit[1], hit[0], piece, where))
                    continue
            # 3) 品牌词 + 诱导词 粘在一起（paypalsecure / secureapple / applesupport）
            done = False
            for t, b in lib.tokens.items():
                if len(t) < 4 or t.isdigit() or t == pv:
                    continue
                if pv.startswith(t) and pv[len(t):] in bait_w:
                    kind = 'embedded'
                elif pv.endswith(t) and pv[:-len(t)] in bait_w:
                    kind = 'embedded'
                elif len(t) >= 7 and t in pv and not _bf(b, 'w'):
                    kind = 'embedded'
                else:
                    continue
                key = (b['id'], kind, where)
                if key not in seen:
                    seen.add(key); found.append((kind, b, t, piece, where))
                done = True
                break
            if done:
                continue
            # 4) 编辑距离
            if len(pv) >= 6 and not pv.isdigit():
                lim = 1 if len(pv) < 10 else 2
                for t, b in lib.fuzzy_tokens:
                    if t.isdigit() or abs(len(t) - len(pv)) > lim or t == pv:
                        continue
                    if osa_distance(pv, t, lim) <= lim and pv not in lib.tokens and pv not in _COMMON_WORDS:
                        key = (b['id'], 'fuzzy', where)
                        if key not in seen:
                            seen.add(key); found.append(('fuzzy', b, t, piece, where))
                        break

    # 子域名部分
    for lb in sub_labels:
        for pc in _pieces(lb):
            check_piece(pc, 'sub', lb == pc)
    # 主域名字部分（整段 + 拆分后的各块）
    if not sld_is_hosted:
        whole = re.sub(r'[^a-z0-9]', '', sld)
        sld_pieces = _pieces(sld)
        check_piece(whole, 'sld', len(sld_pieces) == 1)
        for pc in sld_pieces:
            if pc != whole:
                sib_bait = len(pc) >= 2 and any(x != pc and (x in PINYIN_BAIT or x in bait) for x in sld_pieces)
                check_piece(pc, 'sld', sib_bait)
    else:
        for pc in _pieces(sld):
            check_piece(pc, 'sub', len(_pieces(sld)) == 1)
    return found


# 常见英文词（和品牌词只差一个字母，避免被误判为“仿冒”）
_COMMON_WORDS = {
    'finance', 'balance', 'advance', 'switch', 'applied', 'apples', 'applet', 'chrome', 'chrome', 'amazing', 'amazon', 'google', 'paypay', 'linked',
    'uniswap', 'github', 'gitlab', 'tumblr', 'reddit', 'redbit', 'binary', 'tether', 'bitcoin', 'ledger', 'ledgers', 'discord', 'discover', 'steamy',
    'telegram', 'wechats', 'airbnbs', 'twitter', 'twitch', 'shopify', 'shopped', 'stripes', 'revolut', 'mastercard', 'microsoft', 'uber', 'chases',
    'phantom', 'phantoms', 'kraken', 'cracken', 'wiser', 'boxes', 'signals', 'signaling', 'targets', 'targeted', 'logitech', 'garmin', 'nvidia',
    'adobes', 'canvas', 'canvass', 'notions', 'figment', 'figma', 'slacker', 'slacks', 'zooms', 'shopee', 'shopper', 'rakuten', 'netflix', 'spotify',
    'bluesky', 'pinterest', 'snapchat', 'instagram', 'facebook', 'whatsapp', 'tiktok', 'youtube', 'baidu', 'tmall', 'alibaba',
}


def _fraud_hits(lib, host_pieces, path_pieces, legacy_kw):
    """返回 (host命中的类别列表, path命中的类别列表)。legacy_kw：旧规则已命中的关键词（避免重复）"""
    hc, pc = [], []
    for cat in lib.categories:
        toks = [t.lower() for t in cat.get('url', [])]
        hit_h = hit_p = None
        for t in toks:
            if t in legacy_kw:
                continue
            for piece in host_pieces:
                if piece == t or (len(t) >= 6 and t in piece):
                    hit_h = t
                    break
            if hit_h:
                break
        for t in toks:
            for piece in path_pieces:
                if piece == t or (len(t) >= 6 and t in piece):
                    hit_p = t
                    break
            if hit_p:
                break
        if hit_h:
            hc.append(cat)
        if hit_p:
            pc.append(cat)
    return hc, pc


_IMPERSONATE_CATS = ('gov_service', 'express', 'refund', 'kefu', 'police', 'etc', 'school_fee', 'loan', 'shuadan')
_CAT_WEIGHTS = CAT_WEIGHTS  # id: (域名命中, 路径命中, 消息文本命中)，见 data/rules.json
_ASCII_KW_RE = {}


def _text_hits(lib, text):
    """消息正文里的诈骗话术。返回 [(类别, 命中词数)]"""
    if not text:
        return []
    low = text.lower()
    out = []
    for cat in lib.categories:
        n = 0
        for kw in cat.get('text', []):
            k = kw.lower()
            if k.isascii() and k.isalnum():
                rx = _ASCII_KW_RE.get(k)
                if rx is None:
                    rx = _ASCII_KW_RE[k] = re.compile(r'(?<![a-z0-9])' + re.escape(k) + r'(?![a-z0-9])')
                if rx.search(low):
                    n += 1
            elif k in low:
                n += 1
        if n:
            out.append((cat, n))
    return out


def _query_pairs(query):
    out = []
    for part in query.split('&')[:60]:
        if not part:
            continue
        k, _, v = part.partition('=')
        out.append((unquote(k).lower(), v))
    return out


def _find_redirect_target(lib, p, my_reg, known_redir=False):
    """在查询参数/片段里找“跳去别的网站”的参数，返回目标 URL 或 None"""
    cands = _query_pairs(p['query'])
    if p['fragment'] and '=' in p['fragment']:
        cands += _query_pairs(p['fragment'].split('?', 1)[-1])
    for k, v in cands:
        if k not in lib.redirect_params and not (known_redir and k in _GOOGLE_STYLE_KEYS):
            continue
        val = v
        for _ in range(3):
            nv = unquote(val)
            if nv == val:
                break
            val = nv
        val = val.strip()
        if not val:
            continue
        if val.lower().startswith(('http://', 'https://', '//')) or _DOMAINISH_RE.match(val):
            tp = parse_link(val)
            if tp['host'] and (tp['host'] != p['host']):
                if lib.reg_domain(tp['host']) != my_reg:
                    return val
    return None


def _ext_of(p):
    path = unquote(p['path']).lower().rstrip('/')
    last = path.rsplit('/', 1)[-1]
    if '.' in last:
        ext = last.rsplit('.', 1)[-1]
        if 1 <= len(ext) <= 12:
            return ext
    # ?file=xxx.apk / download=xxx.exe
    for k, v in _query_pairs(p['query']):
        v = unquote(v).lower()
        m = re.search(r'\.([a-z0-9]{2,12})(?:$|[?&#])', v)
        if m and m.group(1) in get_library().extensions:
            return m.group(1)
    return ''


_ASCII_HOST_TLD_OK = re.compile(r'^[a-z]{2,24}$|^xn--[a-z0-9-]+$')


# ═════════════════════════════════════════════════════
#  三、主函数
# ═════════════════════════════════════════════════════
def _mk(rep, level_from_score=True):
    return rep


def analyze_link(raw, text='', legacy=None, resolved=None, _depth=0, lib=None):
    """分析一条链接，返回报告 dict：
       url, host, type, tags, level, label, score, reasons(list[str]), top_reason, brand, official,
       hidden_dest, target(嵌套报告, 若有跳转/短链展开), advice
    resolved：短链展开后的最终地址（可选，由调用方提供）。
    legacy：v1.0.x 的 score_domain 结果（传入可避免重复计算）。
    """
    lib = lib or get_library()
    p = parse_link(raw)
    rep = {'url': p['url'], 'host': p['host'], 'type': '', 'tags': [], 'level': 'unknown', 'label': LEVELS['unknown'], 'score': 0, 'reasons': [],
           'top_reason': None, 'brand': None, 'official': False, 'hidden_dest': False, 'target': None, 'advice': ADVICE['unknown'],
           'flags': [], 'hits': [], 'registrable': ''}
    try:
        _analyze(rep, p, text, legacy, resolved, _depth, lib)
    except Exception:  # 群里不能因为个别输入崩溃
        rep['reasons'] = rep['reasons'] or []
    _finalize(rep)
    return rep


def _finalize(rep):
    s = max(0, min(100, int(rep['score'])))
    rep['score'] = s
    if s >= 70:
        lv = 'high'
    elif s >= 40:
        lv = 'suspicious'
    elif s >= 15:
        lv = 'notice'
    else:
        lv = 'safe' if rep['official'] else 'unknown'
    rep['level'] = lv
    rep['label'] = LEVELS[lv]
    rep['advice'] = ADVICE[lv]
    rep['top_reason'] = rep['reasons'][0] if rep['reasons'] else None
    if not rep['type']:
        rep['type'] = '普通网站（未收录）'


def _analyze(rep, p, text, legacy, resolved, depth, lib):
    H = _Hits()
    scheme = p['scheme']
    host = p['host']
    tips = []

    # ── 1. 非网页协议 ──
    if scheme not in ('http', 'https', 'ftp') or not host:
        host = ''
        sc = lib.schemes.get(scheme)
        if sc is None and scheme not in ('http', 'https'):
            rep['type'] = f'未知协议链接（{scheme}:）'
            H.add('SCHEME_UNKNOWN', 20, f'「{scheme}:」不是普通网页地址，点开会交给手机/电脑上的其他程序处理')
        elif sc:
            rep['type'] = sc['t']
            k = sc['k']
            if k == 'js':
                H.add('SCHEME_JS', 90, '这不是网址，而是一段会直接执行的脚本，常被用来偷账号或弹假页面')
            elif k == 'data':
                H.add('SCHEME_DATA', 80, '这是把整个页面内容塞进链接里的写法，看不到真实网址，常用来做钓鱼页')
            elif k == 'sideload':
                H.add('SCHEME_SIDELOAD', 80, '点开会在苹果手机上安装来路不明的 App（企业签名/侧载），可能是木马或诈骗软件')
            elif k == 'file':
                H.add('SCHEME_FILE', 40, '这是本机文件路径，对别人没有意义，通常是想骗你点开本地文件')
            elif k == 'intent':
                H.add('SCHEME_INTENT', 35, '会唤起安卓手机里的某个程序，可能被用来绕过浏览器拦截')
            elif k == 'deeplink':
                H.add('SCHEME_DEEPLINK', 15, '点开会直接拉起手机里的 App，无法在浏览器里看到真实去向', 'type')
            elif k == 'p2p':
                H.add('SCHEME_P2P', 20, '下载的文件来路不明，可能夹带木马或违规内容', 'type')
            elif k == 'ftp':
                H.add('SCHEME_FTP', 20, 'FTP 文件服务器链接，现在很少正规网站用，请谨慎', 'type')
            else:
                rep['flags'].append(k)
        if not host or scheme not in ('http', 'https', 'ftp'):
            rep['hits'] = list(H.items)
            rep['score'] = H.total()
            rep['reasons'] = [r for _w, r, _i in H.reasons()]
            return

    # ── 2. 主机结构 ──
    reg = lib.reg_domain(host) if not p['ip'] else host
    rep['registrable'] = reg
    labels = host.split('.')
    ext = _ext_of(p)
    path_l = unquote(p['path']).lower()
    full_len = p['orig_len']

    ip_priv = False
    best = None
    if p['ip']:
        ip_priv = _ip_class(p['ip']) == 'private'
        if ip_priv:
            rep['type'] = '内网/本机地址链接'
            H.add('IP_PRIVATE', 20, f'这是内网/本机地址（{p["ip"]}），对群里的其他人没有意义，别人发来多半是误导你操作自己的设备')
            if p['ip_kind'] != 'ipv4' and p['ip_kind'] != 'ipv6':
                H.add('IP_OBFUSCATED', 25, '把 IP 地址写成了数字/十六进制等怪样子，目的是躲开检测')
        else:
            rep['type'] = 'IP 地址直连网站'
            H.add('IP_HOST', 40, f'直接用 IP 地址（{p["ip"]}）当网址，正规网站几乎不会这样，钓鱼和木马站常见')
            if p['ip_kind'] != 'ipv4' and p['ip_kind'] != 'ipv6':
                H.add('IP_OBFUSCATED', 25, '把 IP 地址写成了数字/十六进制等怪样子，目的是躲开检测')
        if p['port'] and p['port'] not in ('80', '443'):
            H.add('IP_PORT', 10, f'带非常规端口 :{p["port"]}')
    else:
        if p['port'] and p['port'] not in ('80', '443', ''):
            H.add('PORT_ODD', 10, f'使用非常规端口 :{p["port"]}')

    if p['userinfo']:
        ui = unquote(p['userinfo'])
        if '.' in ui or '/' in ui:
            H.add('AT_USERINFO', 50, f'网址里有个「@」：@ 前面的「{ui[:40]}」只是障眼法，真正访问的是 {host}')
        else:
            H.add('AT_USERINFO', 25, '网址里带了「@」账号信息，正常分享的链接很少这样写')
    if p['backslash']:
        H.add('BACKSLASH', 15, '网址里混入了反斜杠「\\」，是常见的绕过检测的写法')
    if p.get('invisible'):
        H.add('INVISIBLE_CHAR', 35, '域名里藏着看不见的字符（零宽空格/方向控制符），是伪装网址的常见手法', 'invisible')
    if p['idna_bad']:
        H.add('IDNA_BAD', 25, '域名里有无法正常解析的特殊字符')
    if full_len >= 600:
        H.add('LONG_URL', 15, f'链接特别长（{full_len} 个字符），常用来藏真实去向')
    elif full_len >= 200:
        H.add('LONG_URL', 8, f'链接很长（{full_len} 个字符）')
    pct = len(_PCT_RE.findall(p['url']))
    if '%25' in p['url'] or pct >= 12:
        H.add('HEAVY_ENCODE', 10, '链接里有大量编码字符（%xx），可能在隐藏真实内容')
    if '%25' in p['url']:
        dec = p['path'] + '?' + p['query']
        for _ in range(4):
            nd = unquote(dec)
            if nd == dec:
                break
            dec = nd
        if _HIDDEN_URL_RE.search(dec):
            H.add('HIDDEN_URL', 30, '链接用多层编码（%25…）藏了另一个网址，正常链接不会这样写', 'hidden')

    # ── 3. 识别站点（官方/已收录） ──
    brand_dom, brand = lib.match_brand(host) if not p['ip'] else (None, None)
    site_dom, site = lib.match_site(host) if not p['ip'] else (None, None)
    rdom, rest_ = lib.match_restricted(host) if not p['ip'] else (None, None)
    path_site = None
    for key_dom in ([site_dom] if site_dom else []) + ([brand_dom] if brand_dom else []) + ([host] if host in lib.site_paths else []):
        for ps in lib.site_paths.get(key_dom, []) if key_dom else []:
            if path_l.startswith(ps['p'].lower()) or (ps['p'].lower() in path_l[:12] and ps['p'].startswith('/+')):
                if path_site is None or len(ps['p']) > len(path_site['p']):
                    path_site = ps
    # 官方判定：命中品牌官方域名 / 站点库 / 受限后缀；托管平台、云存储不算官方
    hosting_dom, hosting = lib.match_hosting(host) if not p['ip'] else (None, None)
    is_hosted = bool(hosting) and not (brand and hosting_dom in (brand_dom or ''))
    official = bool(brand or rdom or (site and site.get('f', '') is not None and not hosting))
    if hosting and not brand:
        official = False
    # 在“官方”之上又叠了一层托管（例如 xxx.sharepoint.com、xxx.github.io）：以托管为准
    if hosting and brand and hosting_dom != brand_dom and len(hosting_dom or '') >= len(brand_dom or ''):
        pass
    rep['official'] = official
    if brand:
        rep['brand'] = brand['name']

    flags = set()
    if site:
        flags |= set(f for f in site.get('f', '').split(',') if f)
    if path_site:
        flags |= set(f for f in path_site.get('f', '').split(',') if f)

    if brand and _bf(brand, 'u'):
        flags.add('ugc')
    shortener_dom, shortener = lib.match_shortener(host) if not p['ip'] else (None, None)
    if site and 'short' in flags:
        shortener = shortener or {'n': site['t']}
    if shortener:
        flags.add('short')

    # 类型
    if path_site:
        rep['type'] = path_site['t']
    elif site:
        rep['type'] = site['t']
    elif brand:
        if brand['cat'] == '网盘云服务':
            rep['type'] = f'{brand["name"]}网盘/云存储链接'
            flags.add('ugc')
        else:
            rep['type'] = f'{brand["name"]}官方网站'
    elif rdom:
        rep['type'] = rest_['t']
    if shortener and not (site and 'short' in site.get('f', '')) and not path_site:
        rep['type'] = f'短链接（{shortener["n"]}）'
    rep['flags'] = sorted(flags)

    # 官方站点的附加提示（不叠加，取最高）
    if official and not is_hosted:
        top = 0
        def bump(w, why):
            nonlocal top
            if w > top:
                top = w
            H.add('SITE_' + why[0], w, why[1], 'site')
        if 'ugc' in flags:
            bump(15, ('UGC', '这个网站上的内容是用户自己上传/发布的，域名正规不代表里面的文件、表单或页面可信'))
        if 'pay' in flags:
            bump(15, ('PAY', '这是收款/付款类链接：付款前务必核对金额和收款方，陌生人发来的不要付'))
        if 'invite' in flags:
            bump(15, ('INVITE', '这是邀请进群/加好友的链接：陌生人拉群常是刷单、投资、博彩诈骗的入口'))
        if 'short' in flags:
            bump(15, ('SHORT', '这是短链接，看不到最终会去哪个网站'))
            rep['hidden_dest'] = True
        if 'dl' in flags:
            bump(15, ('DL', '这是安装包/内测应用的下载入口，只装官方渠道的软件'))
        if 'login' in flags:
            tips.append('这是登录/授权页：输入密码前确认地址栏确实是该官方域名')
        if 'redir' in flags:
            rep['hidden_dest'] = True
    elif brand is None and site is None and rdom is None:
        pass

    # ── 4. 非官方站点：托管/短链/应用分发 ──
    ad_dom, ad = lib.match_app_dist(host) if not p['ip'] else (None, None)
    if ad and not official:
        rep['type'] = f'应用分发/第三方商店（{ad["n"]}）'
        H.add('APP_DIST', 40 if ad.get('x') else 25, f'{ad["n"]} 不是官方应用商店，骗子常用它发假 App、改包软件，装之前先确认来源' if not ad.get('x') else f'{ad["n"]}是 App 内测分发平台，不是应用商店；骗子很爱用它派发假客服 App、刷单 App、投资 App，千万别装陌生人给的')
    if hosting and not (brand and is_hosted is False):
        kinds = {'free': '免费托管网站', 'tunnel': '内网穿透临时地址', 'ddns': '动态域名', 'storage': '云存储/CDN 文件链接', 'builder': '建站/表单工具页面'}
        kd = hosting['k']
        if not site or not official:
            rep['type'] = f'{kinds[kd]}（{hosting["n"]}）'
        base = {'free': 15, 'builder': 12, 'storage': 12, 'tunnel': 30, 'ddns': 30}[kd]
        why = {
            'free': f'{hosting["n"]} 是免费托管平台，任何人几分钟就能搭一个页面，页面内容与「{hosting["n"]}」本身无关',
            'builder': f'{hosting["n"]} 是任何人都能用的建站/表单工具，页面内容由制作者决定，钓鱼表单也常用它',
            'storage': f'{hosting["n"]} 是谁都能上传文件的云存储，文件/页面内容由上传者决定',
            'tunnel': f'{hosting["n"]} 是临时的内网穿透地址，正规服务几乎不会用它对外提供网站',
            'ddns': f'{hosting["n"]} 是动态域名服务（免费二级域名），骗子常用来快速搭站、频繁换地址',
        }[kd]
        H.add('HOSTING_' + kd.upper(), base, why, 'hosting')
        if hosting_dom != reg or True:
            sub_text = host[:-len(hosting_dom) - 1] if host.endswith('.' + hosting_dom) else ''
            pieces = _pieces(sub_text) + _pieces(path_l)
            bait_hit = [x for x in pieces if x in lib.bait and x not in ('com', 'net', 'cn', 'app', 'web', 'online', 'store', 'shop', 'mall', 'team', 'id', 'mobile', 'center', 'vip', 'portal')]
            brand_hit = None
            for x in pieces:
                b = lib.tokens.get(x)
                if b and (len(x) >= 4):
                    brand_hit = (b, x)
                    break
            if brand_hit:
                H.add('HOSTING_BRAND', 40, f'在 {hosting["n"]} 这种谁都能注册的地方出现了「{brand_hit[0]["name"]}」字样，很可能是冒牌页面', 'brandgroup')
            elif bait_hit:
                H.add('HOSTING_BAIT', 30, f'在 {hosting["n"]} 上放着“登录/验证/账号”之类的页面，是典型的钓鱼套路', 'hosting_bait')

    # ── 5. 非官方站点：旧规则底分 + 品牌仿冒 + 后缀 ──
    legacy_kw = set()
    if not official or is_hosted:
        if not p['ip']:
            lg = legacy if (legacy is not None and legacy.get('domain') == host) else score_domain(host)
            ctx = build_context(host)
            legacy_kw = set(ctx.get('hit_keywords') or [])
            if ctx.get('imitation_brand'):
                rep['brand'] = ctx['imitation_brand']
                best = ('legacy', ctx['imitation_brand'])
            for kw in ctx.get('hit_keywords') or []:
                for c in lib.categories:
                    if kw in [t.lower() for t in c.get('url', [])]:
                        rep.setdefault('_fraud_top', c['name'])
                        break
                if '_fraud_top' in rep:
                    break
            for rid in lg.get('hits', []):
                w = WEIGHTS.get(rid, 0)
                if rid == 'MANY_HYPHENS' and 'xn--' in host and host.replace('xn--', '').count('-') < 2:
                    continue
                grp = 'brandgroup' if rid == 'IMITATION_BRAND' else rid
                H.add('L_' + rid, w, _reason_for(rid, ctx), grp)
        tld = labels[-1] if labels else ''
        if tld in lib.extra_risky_tlds and tld not in HIGH_RISK_TLDS and not p['ip']:
            tip = '.zip/.mov 和文件后缀同名，容易被当成文件名，其实是网址' if tld in ('zip', 'mov') else f'使用了垃圾/钓鱼站点常见的后缀 .{tld}'
            H.add('RISKY_TLD_EXT', 15, tip, 'tld')
        if tld in HIGH_RISK_TLDS:
            H.items.pop('L_RISKY_TLD', None) if False else None

    brand_found = []
    if (not official or is_hosted) and not p['ip']:
        brand_found = _brand_matches(lib, host, reg, path_l)
        # 在 xn-- 域名里做形近字还原
        if any(l.startswith('xn--') for l in labels):
            uni = p['host_unicode']
            deco = strip_marks(uni)
            for lb in deco.split('.')[:-1]:
                lb2 = re.sub(r'[^a-z0-9]', '', lb)
                for t, b in lib.tokens.items():
                    if len(t) >= 4 and (lb2 == t or skeleton(lb2) == skeleton(t)) and lb2.isascii():
                        brand_found.append(('idn', b, t, lb, 'sld'))
                        break
            single = True
            latin_mix = False
            for lb in uni.split('.')[:-1]:
                sc_ = {unicodedata.name(ch, '').split(' ')[0] for ch in lb if ch.isalpha()}
                if 'LATIN' in sc_ and len(sc_) >= 1 and not lb.isascii():
                    single = False
                    latin_mix = True
            if single and not any(f[0] == 'idn' for f in brand_found):
                H.add('PUNYCODE', 15, f'域名用了非英文字符（xn--），浏览器里显示为「{uni}」，请确认是不是你认识的网站', 'puny')
            else:
                H.add('PUNYCODE', 40 if latin_mix else 30, f'域名用了国际化字符（xn--），浏览器里显示的可能是「{uni}」——这类域名常用“长得一样的外文字母”冒充大站', 'puny')
        if any(not l.isascii() for l in p['host_unicode'].split('.')) or any(l.startswith('xn--') for l in labels):
            for lb in p['host_unicode'].split('.')[:-1]:
                scripts = {unicodedata.name(ch, '').split(' ')[0] for ch in lb if ch.isalpha()}
                if 'LATIN' in scripts and (scripts & {'CYRILLIC', 'GREEK', 'ARMENIAN'}):
                    H.add('MIXED_SCRIPT', 45, f'域名「{lb}」混用了拉丁字母和西里尔/希腊字母，肉眼看不出区别，是典型的同形字钓鱼', 'puny_mix')
    cc_note = [False]
    sld_name = reg.split('.')[0] if reg else ''
    if brand_found:
        rank = {'idn': 55, 'homoglyph': 45, 'exact': 40, 'embedded': 40, 'fuzzy': 25}
        def strength(f):
            kind, b, t, piece, where = f
            w = rank[kind]
            if where == 'sub' and kind in ('exact', 'embedded'):
                w = 50
            if _bf(b, 'w') and kind in ('exact', 'embedded') and not (any(x in lib.bait for x in _pieces(host + '.' + path_l)) or bool(legacy_kw)):
                w = 0
            if kind == 'exact' and where == 'sld' and t == sld_name and _cc_suffix(reg, t):
                w = 0 if _bf(b, 'c') and reg.count('.') == 1 else 15
                cc_note[0] = True
            if kind == 'embedded':
                rem = piece.replace(t, '', 1)
                strong = rem in lib.bait or any(len(x) >= 5 and x in rem for x in lib.bait)
                w = (55 if strong else 25) if where == 'sld' else (60 if strong else 30)
            if kind == 'exact' and where == 'sld' and t == sld_name and reg.count('.') == 1 and labels[-1] not in HIGH_RISK_TLDS \
                    and labels[-1] not in lib.extra_risky_tlds and w == 40:
                w = 25
                cc_note[0] = True
            if kind == 'exact' and where == 'sld' and len(t) < 4 and not any(x != t and (x in PINYIN_BAIT or x in lib.bait) for x in _pieces(sld_name)):
                w = min(w, 20)
            return w
        scored = sorted(((strength(f), f) for f in brand_found), key=lambda x: -x[0])
        if scored and scored[0][0] > 0:
            w, (kind, b, t, piece, where) = scored[0]
            offi = ('、'.join(b['domains'][:2]))
            nm = b['name']
            hp = _pieces(host) + _pieces(path_l)
            bait_present = any(x in lib.bait or x in PINYIN_BAIT for x in hp) or any(x.isdigit() and 4 <= len(x) <= 6 for x in hp) or bool(legacy_kw)
            if bait_present and kind in ('exact', 'embedded'):
                w += 15
            elif bait_present and kind in ('homoglyph', 'fuzzy'):
                w += 10
            if kind == 'idn':
                msg = f'域名用外文字母“扮”成了「{nm}」，真正的官方域名是 {offi}'
            elif kind == 'homoglyph':
                msg = f'「{piece}」是把「{t}」里的字母换成了形近字符（如 1→l、0→o、rn→m），疑似仿冒「{nm}」，官方域名是 {offi}'
            elif kind == 'fuzzy':
                msg = f'「{piece}」和「{t}」只差一两个字母，疑似拼写仿冒「{nm}」，官方域名是 {offi}'
            elif where == 'sub':
                msg = f'域名里藏着「{nm}」字样，但网站真正的主域是 {reg}，不是{nm}官方（官方是 {offi}）'
            elif cc_note[0] and w in (15, 25, 40):
                msg = f'域名里是「{nm}」的名字但不在已收录的官方域名里，可能是它的地区站，也可能是仿冒，请对照官方域名（{offi}）确认'
            else:
                msg = f'域名带有「{nm}」字样，但并不是{nm}官方域名（官方是 {offi}）'
            H.add('BRAND_' + kind.upper(), w, msg, 'brandgroup')
            rep['brand'] = nm
            best = (kind, nm)
    # 知名网址被塞进子域名里（bit.ly.xxx.top / taobao.com.xxx.top）
    if (not official or is_hosted) and not p['ip'] and len(labels) - len(reg.split('.')) >= 2:
        for i in range(len(labels) - len(reg.split('.')) - 1):
            cand = labels[i] + '.' + labels[i + 1]
            if cand != reg and (cand in lib.brand_domains or cand in lib.shorteners or cand in lib.site_hosts):
                H.add('DOMAIN_IN_SUB', 50, f'域名前半段写成了「{cand}」，让人以为是知名网站，但网站真正的主域是 {reg}', 'brandgroup')
                break
    # 旧规则只靠“品牌词子串”认出了品牌（如 ccb、jd 这类短词），但域名里同时带诱导词：加强
    if best and best[0] == 'legacy' and not official and not p['ip']:
        hp = _pieces(host) + _pieces(path_l)
        if any(x in lib.bait for x in hp) or any(x.isdigit() and 4 <= len(x) <= 6 for x in hp) or legacy_kw:
            H.add('BRAND_LEGACY_BAIT', 55, f'疑似仿冒「{best[1]}」，而且域名里还带着“客服/积分/验证”这类诱导词', 'brandgroup')
    # 假政府网站
    if (not official) and not p['ip']:
        gov_piece = None
        for pc in _pieces('.'.join(labels[:-1])):
            if pc in ('gov', 'govcn', 'zhengfu', 'zhengwu', 'gongan', 'jiancha', 'fayuan'):
                gov_piece = pc
                break
        foreign_gov = (len(labels) >= 3 and re.fullmatch(r'[a-z]{2}', labels[-1] or '') and labels[-1] not in HIGH_RISK_TLDS and labels[-1] not in lib.extra_risky_tlds
                       and labels[-2] in ('gov', 'gob', 'gouv', 'govt', 'go', 'gv', 'gc')) or (len(labels) == 2 and labels[0] in ('gov', 'gob', 'gouv') and re.fullmatch(r'[a-z]{2}', labels[1]))
        if foreign_gov and not host.endswith('.gov.cn') and 'gov-cn' not in host and '.gov.cn.' not in host + '.':
            if rep['type'] in ('', '普通网站（未收录）'):
                rep['type'] = '外国政府网站（.%s）' % '.'.join(labels[-2:])
            if rep.get('brand') == '政府网站':
                H.items.pop('L_IMITATION_BRAND', None)
                rep['brand'] = None
                if best and best[0] == 'legacy':
                    best = None
        elif '.gov.cn.' in host + '.' or 'gov-cn' in host or 'gov.cn' in host.replace('.gov.cn', '', 1) or gov_piece:
            if not host.endswith('.gov.cn') and not rdom:
                H.add('GOV_FAKE', 45, '域名假装成政府网站，但真正的政务网站域名都以 .gov.cn 结尾', 'brandgroup')
                if not rep['brand']:
                    rep['brand'] = '政府网站'
                best = best or ('gov', '政府网站')
        if host.endswith('.edu.cn.') or ('edu-cn' in host and not host.endswith('.edu.cn')):
            H.add('EDU_FAKE', 30, '域名假装成高校网站，但真正的高校域名以 .edu.cn 结尾', 'brandgroup')

    # ── 6. 诈骗关键词（域名/路径/消息） ──
    if not official or is_hosted:
        host_pieces = _pieces('.'.join(labels[:-1])) if not p['ip'] else []
        path_pieces = _pieces(path_l) + _pieces(unquote(p['query']).lower())[:30]
        hc, pcats = _fraud_hits(lib, host_pieces, path_pieces, legacy_kw)
        hs = 0
        for i, c in enumerate(sorted(hc, key=lambda c: -_CAT_WEIGHTS.get(c['id'], (10, 5, 5))[0])):
            w = _CAT_WEIGHTS.get(c['id'], (10, 5, 5))[0]
            hs += w if i == 0 else max(5, w // 2)
            if hs > 45:
                hs = 45
        if len(hc) >= 2:
            hs = min(45, hs + 10)
        if hc:
            top = max(hc, key=lambda c: _CAT_WEIGHTS.get(c['id'], (10, 5, 5))[0])
            if _CAT_WEIGHTS.get(top['id'], (10,))[0] >= 15 or len(hc) >= 2:
                H.add('FRAUD_HOST', hs, f'域名里带有{top["name"]}类常见词', 'fraud_host')
            else:
                H.add('FRAUD_HOST', hs, f'域名里带有“{top["name"]}”相关的词', 'fraud_host')
            rep['_fraud_top'] = top['name']
            tld_ = labels[-1] if labels else ''
            if not p['ip'] and (tld_ in HIGH_RISK_TLDS or tld_ in lib.extra_risky_tlds) and any(c['id'] in _IMPERSONATE_CATS for c in hc):
                H.add('FRAUD_TLD', 15, f'诈骗常用词配上了常被滥用的廉价后缀 .{tld_}', 'fraud_tld')
        ps = 0
        for i, c in enumerate(sorted(pcats, key=lambda c: -_CAT_WEIGHTS.get(c['id'], (10, 5, 5))[1])):
            w = _CAT_WEIGHTS.get(c['id'], (10, 5, 5))[1]
            ps += w if i == 0 else max(3, w // 2)
            ps = min(ps, 30)
        if pcats and not (official and not is_hosted):
            topp = max(pcats, key=lambda c: _CAT_WEIGHTS.get(c['id'], (10, 5, 5))[1])
            H.add('FRAUD_PATH', ps, f'链接路径里出现{topp["name"]}相关的词', 'fraud_path')
            rep.setdefault('_fraud_top', topp['name'])
        # 路径里的“登录/验证”词 + 未收录域名：小幅加分
        lp = [x for x in _pieces(path_l) if x in lib.login_path]
        if lp and not official and not p['ip']:
            H.add('LOGIN_PATH', 8, '路径里有“登录/验证/支付”之类的字眼，而网站本身并非官方', 'loginpath')
        # 路径里提到品牌（evil.top/alipay/login）
        if not official:
            for x in _pieces(path_l)[:12]:
                b = lib.tokens.get(x)
                if b and len(x) >= 4 and not (_bf(b, 'w')) and b['name'] != rep.get('brand'):
                    H.add('BRAND_IN_PATH', 20, f'路径里写着「{b["name"]}」，但网站并不是{b["name"]}官方域名，有“借名”嫌疑', 'brandpath')
                    if not rep['brand']:
                        rep['brand'] = b['name']
                    break
        # 消息正文话术
        th = _text_hits(lib, text) if text else []
        if th:
            ts = 0
            names = []
            for c, n in sorted(th, key=lambda t: -_CAT_WEIGHTS.get(t[0]['id'], (0, 0, 5))[2]):
                w = _CAT_WEIGHTS.get(c['id'], (0, 0, 5))[2]
                ts += w if n >= 2 else max(3, w // 2)
                names.append(c['name'])
            ts = min(ts, 30)
            if ts >= 6:
                H.add('FRAUD_TEXT', ts, f'发消息的话术带有“{names[0]}”特征（只是提醒，不代表链接一定有问题）', 'fraud_text')
                rep.setdefault('_fraud_top', names[0])

    # ── 7. 下载/扩展名 ──
    if ext and ext in lib.extensions:
        e = lib.extensions[ext]
        k = e['k']
        tag = e['t']
        rep['tags'].append(tag)
        trusted = official and not is_hosted and 'ugc' not in flags
        if k == 'exec':
            H.add('DL_EXEC', 15 if trusted else 45, f'链接直接下载「{tag}」；' + ('来自已收录的官方站点，仍请核对来源' if trusted else '来源不明的安装包是木马、盗号软件的主要载体，不要装'), 'dl')
        elif k == 'profile':
            H.add('DL_PROFILE', 20 if trusted else 55, f'链接下载「{tag}」；描述文件装上后可被用来监控流量、劫持网络，来路不明的千万别装', 'dl')
        elif k == 'macro':
            H.add('DL_MACRO', 15 if trusted else 40, f'链接下载「{tag}」；打开后若提示“启用宏/启用内容”，请不要点', 'dl')
        elif k == 'archive':
            H.add('DL_ARCHIVE', 5 if trusted else 15, f'链接下载「{tag}」；压缩包里可能装着木马，来源不明别解压运行', 'dl')
        elif k == 'p2p':
            H.add('DL_P2P', 12, f'链接下载「{tag}」；BT 资源常夹带木马或违规内容', 'dl')
        if not rep['type'] or rep['type'] == '普通网站（未收录）':
            rep['type'] = f'文件下载链接（{tag}）'

    # ── 8. 跳转参数 / 短链展开：递归分析目标 ──
    target_url = None
    reason_prefix = ''
    if resolved and depth < 2:
        target_url = resolved
        reason_prefix = 'short'
    if not target_url and depth < 2:
        kr = bool(site and 'redir' in flags) or bool(path_site and 'redir' in path_site.get('f', ''))
        t = _find_redirect_target(lib, p, reg, kr)
        if t:
            target_url = t
            reason_prefix = 'redir'
    if target_url:
        sub = analyze_link(target_url, text='', _depth=depth + 1, lib=lib)
        rep['target'] = {k: sub[k] for k in ('url', 'host', 'type', 'level', 'label', 'score', 'reasons', 'brand')}
        thost = sub['host'] or target_url[:40]
        if reason_prefix == 'short':
            rep['hidden_dest'] = False
            H.add('SHORT_RESOLVED', 0, f'短链接展开后指向 {thost}（{sub["type"]}）', 'short_res')
        else:
            known_redir = bool(site and 'redir' in flags) or bool(path_site and 'redir' in path_site.get('f', ''))
            if known_redir:
                H.add('REDIRECT', 0, f'这是跳转页，点开后实际去往 {thost}（{sub["type"]}）', 'redir')
            else:
                H.add('OPEN_REDIRECT', 25, f'链接带有跳转参数，点开后会被送到另一个网站 {thost}', 'redir')
            rep['hidden_dest'] = True
        if sub['score'] >= 15:
            H.add('TARGET_RISK', min(100, sub['score']), f'跳转/展开后的目标「{thost}」：{sub["label"]}（{sub["top_reason"] or sub["type"]}）', 'target')
        if sub['level'] in ('suspicious', 'high') and rep['type'] in ('', '普通网站（未收录）'):
            rep['type'] = f'跳转链接 → {sub["type"]}'
    elif shortener and not official:
        # 非官方短链：目标被隐藏
        H.add('SHORTENER', 15, f'这是短链接（{shortener["n"]}），看不出最终会去哪个网站；陌生人发来的短链先别点', 'short')
        rep['hidden_dest'] = True
    elif shortener and official and not rep['hidden_dest']:
        rep['hidden_dest'] = True

    if shortener and not target_url and not any(r.startswith('这是短链接') or r.startswith('这是短链接（') for _w, r, _i in H.reasons()):
        if official:
            H.add('SHORT_OFFICIAL', 15, '这是短链接，看不到最终会去哪个网站', 'site')

    # ── 9. 最终类型与分数 ──
    dominant = None
    score = H.total()
    reasons = H.reasons()
    if rep['type'] in ('', '普通网站（未收录）') and not p['ip']:
        if best and score >= 40:
            rep['type'] = f'疑似仿冒「{rep["brand"]}」的站点'
        elif rep.get('_fraud_top') and score >= 40:
            rep['type'] = f'疑似{rep["_fraud_top"]}类站点'
        elif hosting:
            pass
        elif rdom:
            rep['type'] = rest_['t']
    if p['ip'] and rep['type'] in ('IP 地址直连网站',) and ext:
        rep['type'] = 'IP 地址直连的文件下载'
    if best and score >= 40 and not official and rep['type'].startswith(('普通网站', '免费托管', '建站', '云存储', '动态域名', '内网穿透', '文件下载')):
        rep['type'] = (f'疑似冒充{best[1]}的站点' if best[0] == 'gov' else f'疑似仿冒「{best[1]}」的站点')
    if rep['type'] == '普通网站（未收录）' and best and score >= 40:
        rep['type'] = (f'疑似冒充{best[1]}的站点' if best[0] == 'gov' else f'疑似仿冒「{best[1]}」的站点')
    if rep['type'].startswith('疑似仿冒「') and rep.get('brand') and best and best[0] == 'legacy':
        pass
    rep['hits'] = list(H.items)
    rep['score'] = score
    rep['reasons'] = [r for w, r, _i in reasons if w > 0 or _i in ('SHORT_RESOLVED', 'REDIRECT')]
    if tips:
        rep['tips'] = tips
    rep.pop('_fraud_top', None)


def is_short_host(host, lib=None):
    """是否是短链接服务（第三方短链或各平台官方短链）"""
    lib = lib or get_library()
    h = (host or '').lower().strip('.')
    if not h:
        return False
    if lib.match_shortener(h)[0]:
        return True
    d, site = lib.match_site(h)
    return bool(site and 'short' in site.get('f', ''))


def is_official_host(host, lib=None):
    """扩展官方判定（品牌库 + 受限后缀 + 旧白名单），托管/云存储子域不算官方"""
    lib = lib or get_library()
    h = (host or '').lower().strip('.')
    if not h:
        return False
    if lib.match_hosting(h)[0]:
        b = lib.match_brand(h)[0]
        hd = lib.match_hosting(h)[0]
        if not (b and len(b) >= len(hd)):
            return False
    if lib.match_brand(h)[0] or lib.match_restricted(h)[0]:
        return True
    return False


# ═════════════════════════════════════════════════════
#  四、提取与输出
# ═════════════════════════════════════════════════════
URL_RE = re.compile(r'https?://[^\s<>"\']+', re.I)
# 边界只看半角字母数字：「请到icbc-kefu.top激活」这种紧贴汉字的裸域名也要能取出来；
# 标签数封顶 {1,12}，避免「a.a.a.a…」这类输入让正则退化成平方级（实测 5000 字符 300ms）。
BARE_DOMAIN_RE = re.compile(r'(?<![a-z0-9_-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,12}[a-z]{2,}(?![a-z0-9_-])', re.I)
SPECIAL_RE = re.compile(r'(?<![a-z0-9+.\-])((?:javascript|vbscript|data|file|itms-services|intent|blob)\s*:[^\s<>"\']{0,300}|(?:weixin|wechat|alipays?|taobao|tmall|mqq|mqqapi|mqqopensdkapi|tg|snssdk1128|bilibili|sinaweibo|pinduoduo|meituan|dingtalk|whatsapp|steam|discord|magnet|thunder|ed2k|ftp|sms|smsto|tel|mailto)://?[^\s<>"\']{0,300}|magnet:\?[^\s<>"\']{0,300})', re.I)


def normalize_for_extract(text):
    """提取前把全角字符折成半角（ｈｔｔｐ：／／ → http://、ｗｗｗ．ａ．ｃｏｍ → www.a.com），
    并把中文句号「。」/半角形「｡」当作域名点。

    中文输入法、OCR、微信转发都会把链接写成全角，若不折半角则整条链接提取不到，
    等于把最可疑的那类"手打/改写过的链接"全部漏掉。NFKC 对中文正文无副作用；
    替换「。」只在提取副本上做，判定仍用原文。"""
    if not text:
        return text
    text = _INVIS_RE.sub('', text)  # v2.2.0：零宽字符先去掉再提取（判定时另行标红旗）
    return unicodedata.normalize('NFKC', text).replace('。', '.').replace('\uff61', '.').replace('\u3002', '.').replace('](', '] (')


_BRIDGE_TAIL_RE = re.compile(r'[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+')  # 续段只收半角 URL 字符，不吞中文


def _bridge_spaces(raw, tail):
    """修 OCR/转发常见的“链接被空格打断”：http://kefu -verify.net → http://kefu-verify.net。

    tail 是原文本里紧跟 raw 之后的内容。只在“空格 + 半角字母数字”这种明显的续段上拼接，
    遇到中文/标点就原样返回，避免把后面的正文吞进链接。"""
    if not tail or tail[0] not in ' \t':
        return raw
    rest = tail[1:]
    if not rest or not (rest[0].isascii() and (rest[0].isalnum() or rest[0] in '-.')):
        return raw
    # 只有“明显没写完”的链接才拼：续段以 - 或 . 开头、链接以 - 或 . 结尾、或主机还没有合法后缀。
    # 否则「https://www.icbc.com.cn 5分钟内有效」会被拼成 www.icbc.com.cn5分钟内有效（误报高度可疑）。
    host = parse_link(raw)['host']
    tld = host.rsplit('.', 1)[-1] if '.' in host else ''
    unfinished = rest[0] in '-.' or raw[-1] in '-.' or not tld or (tld not in KNOWN_TLDS and tld not in HIGH_RISK_TLDS)
    if not unfinished:
        return raw
    m = _BRIDGE_TAIL_RE.match(rest)
    if not m:
        return raw
    return raw + m.group(0)


def extract_links(text, limit=5):
    """从消息里取链接，返回 [(原始链接, 规范化主机或伪主机)]，总数最多 limit 个。
    http(s) 链接的“主机”与 v1.0.x 的 extract_domains 一致（含 IDN/数字IP 的规范化）。"""
    if not text or not isinstance(text, str):
        return []
    out = []
    norm = normalize_for_extract(text)
    urls = []
    for m in URL_RE.finditer(norm):
        raw = m.group(0)
        cand = _bridge_spaces(raw, norm[m.end():])
        urls.append(cand if cand != raw and parse_link(cand)['host'] and '.' in parse_link(cand)['host'] else raw)
    # 有 http 链接时也要找裸域名：否则「官网 https://真官网 … 请到 假域名.top 激活」只会检测真官网、整体判「未见异常」。
    # 已经在 http 链接里的部分先抹掉，避免重复。
    masked = URL_RE.sub(lambda mm: ' ' * len(mm.group(0)), norm)
    n_http = len(urls)
    urls += [m for m in BARE_DOMAIN_RE.findall(masked)]
    seen_hosts = set()
    for i, raw in enumerate(urls):
        if len(out) >= limit:
            break
        bare = i >= n_http
        p = parse_link(raw)
        h = p['host']
        if not h or ('.' not in h and not p['ip']):  # v2.2.0：纯 IPv6 链接也要检测
            continue
        if bare and h in seen_hosts:
            continue
        seen_hosts.add(h)
        if bare and not p['ip']:
            tld = h.rsplit('.', 1)[-1]
            if tld not in KNOWN_TLDS and tld not in get_library().extra_risky_tlds and not tld.startswith('xn--'):
                continue
        out.append((raw, h))
    for m in SPECIAL_RE.findall(norm):  # 全角「ｊａｖａｓｃｒｉｐｔ：」同样折半角后再找
        if len(out) >= limit:
            break
        raw = m if isinstance(m, str) else m[0]
        p = parse_link(raw)
        if p['scheme'] and p['scheme'] not in ('http', 'https'):
            out.append((raw, p['scheme'] + ':'))
    return out


def short_text(s, n=80):
    s = s or ''
    return s if len(s) <= n else s[:n - 1] + '…'


def format_report(rep, with_reasons=3):
    """/链接体检 命令的输出（可展示多条原因）"""
    lines = ['🔍 链接体检', f'链接：{short_text(rep["url"], 90)}', f'类型：{_type_line(rep)}', f'风险：{rep["label"]}']
    rs = rep['reasons'][:with_reasons]
    if rs:
        if len(rs) == 1:
            lines.append(f'原因：{rs[0]}')
        else:
            lines.append('原因：')
            lines += [f'  {i}. {r}' for i, r in enumerate(rs, 1)]
    for t in rep.get('tips', [])[:1]:
        lines.append(f'提示：{t}')
    lines.append('')
    lines.append(rep['advice'])
    lines.append('（仅供参考）')
    return '\n'.join(lines)


def _type_line(rep):
    t = rep['type']
    tags = [x for x in rep.get('tags', []) if x not in t]
    if tags:
        t += ' · ' + '、'.join(tags)
    return t


def format_type_line(rep):
    """show_link_type 模式下，对每条链接回一行简短识别"""
    ico = {'safe': '✅', 'unknown': '❔', 'notice': 'ℹ️', 'suspicious': '⚠️', 'high': '🚫'}[rep['level']]
    host = rep['host'] or short_text(rep['url'], 40)
    extra = ''
    if rep['reasons'] and rep['level'] in ('notice', 'suspicious', 'high'):
        extra = f'｜{rep["reasons"][0]}'
    return f'{ico} {host}：{_type_line(rep)}（{rep["label"]}）{extra}'
