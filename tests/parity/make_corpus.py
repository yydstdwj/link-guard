# -*- coding: utf-8 -*-
"""生成 Python/JS 对拍语料（固定随机种子，可复现）。
来源：插件回归样本 link_cases.py、盲测集、Tranco 热门域名（若有）、随机构造的对抗样本、整段短信样本。"""
import csv
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from link_cases import CASES  # noqa: E402
from samples import HOLDOUT_OK, HOLDOUT_SUS, MESSAGES  # noqa: E402

TRANCO = os.environ.get('TRANCO_CSV', os.path.join(ROOT, 'top-1m.csv'))


def gen_fuzz(rnd, n):
    brands = ['paypal', 'apple', 'alipay', 'taobao', 'icbc', 'wechat', 'weixin', 'steam', 'steamcommunity', 'microsoft', 'netflix', 'jd', 'qq', 'douyin',
              'binance', 'metamask', 'amazon', 'google', 'ccb', 'boc', '12306', 'gov', 'chsi', 'bilibili', 'pinduoduo', 'meituan', 'genshin', 'mihoyo']
    bait = ['login', 'verify', 'secure', 'kefu', 'tuikuan', 'pay', 'account', 'update', 'support', 'jifen', 'hongbao', 'gift', 'free', 'claim', 'vip', 'service', 'help']
    tlds = ['com', 'cn', 'top', 'xyz', 'cc', 'vip', 'net', 'org', 'com.cn', 'co.uk', 'de', 'io', 'zip', 'mov', 'tk', 'shop', 'gov.cn', 'edu.cn', 'cn.com', 'app', 'dev', 'ru']
    hosting = ['github.io', 'vercel.app', 'netlify.app', 'pages.dev', 'ngrok.io', 'duckdns.org', 'blogspot.com', 'web.app', 'firebaseapp.com', 'sharepoint.com']
    homo = {'a': ['а', 'ɑ', '4'], 'e': ['е', '3'], 'o': ['о', '0', 'ο'], 'i': ['і', '1', 'l'], 'l': ['1', 'ӏ', 'I'], 'p': ['р'], 'c': ['с'], 's': ['ѕ', '5'], 'm': ['rn']}
    paths = ['', '/', '/login', '/verify/account', '/s/abc', '/app.apk', '/x.mobileconfig', '/doc.docm', '/pkg.zip', '/redirect?url=https://evil-login.top/',
             '/?target=http%3A%2F%2Fpaypa1.com%2F', '/tuikuan/refund', '/shuadan/task', '/%E7%99%BB%E5%BD%95', '/a%25b', '/path?file=setup.exe', '/#/?redirect=https://x.top']
    zw = ['\u200b', '\u00ad', '\ufeff', '\u200d']
    out = []
    for _ in range(n):
        k = rnd.random()
        b = rnd.choice(brands)
        if k < 0.25:
            host = '-'.join(rnd.sample([b] + bait, rnd.randint(1, 3))) + '.' + rnd.choice(tlds)
        elif k < 0.4:
            w = ''.join(rnd.choice(homo[c]) if c in homo and rnd.random() < 0.4 else c for c in b)
            host = w + '.' + rnd.choice(tlds)
        elif k < 0.5:
            host = rnd.choice(bait) + '-' + b + '.' + rnd.choice(hosting)
        elif k < 0.58:
            host = b + '.com.' + rnd.choice(bait) + '-' + str(rnd.randint(1, 999)) + '.' + rnd.choice(tlds)
        elif k < 0.64:
            host = rnd.choice(['192.168.1.1', '45.12.34.56', '0x7f000001', '3232235777', '0300.0250.01.01', '[::1]', '[2001:db8::1]', '[::ffff:10.0.0.1]', '1.2.3.4:8080', '[fe80::1%25eth0]', '010.1.1.1', '127.1'])
        elif k < 0.7:
            host = rnd.choice(['例子.中国', 'ПРИМЕР.рф', 'bücher.de', 'straße.de', 'аррӏе.com', 'gооgle.com', 'αpple.com', 'xn--80ak6aa92e.com', 'xn--pple-43d.com',
                               'xn--zz.com', 'xn--a.com', '测试.top', 'ｗｗｗ．ｔａｏｂａｏ．ｃｏｍ', 'taobao。com', '😀.com', 'עברית.com', 'abcعربي.com', 'a\u0301pple.com'])
        elif k < 0.75:
            h = rnd.choice(brands) + '.com'
            i = rnd.randint(0, len(h) - 1)
            host = h[:i] + rnd.choice(zw) + h[i:]
        else:
            host = ''.join(rnd.choice('abcdefghijklmnopqrstuvwxyz0123456789-') for _ in range(rnd.randint(3, 25))).strip('-') + '.' + rnd.choice(tlds)
        scheme = rnd.choice(['https://', 'http://', '', '//', 'HTTPS://', 'ftp://'])
        user = rnd.choice(['', '', '', 'www.taobao.com@', 'user:pass@', 'paypal.com%2Flogin@'])
        u = scheme + user + host + rnd.choice(paths)
        if rnd.random() < 0.05:
            u = u + '?q=' + 'A' * rnd.randint(150, 700)
        if rnd.random() < 0.05:
            u = u.replace('/', '\\', 1) if '/' in u else u
        out.append(u)
    specials = ['javascript:alert(1)', 'JaVaScRiPt:void(0)', 'data:text/html;base64,PGh0bWw+', 'itms-services://?action=download-manifest&url=https://x.top/a.plist',
                'intent://scan/#Intent;scheme=zxing;end', 'weixin://dl/business/?t=abc', 'alipays://platformapi/startapp?appId=1', 'tel:10086', 'mailto:a@b.com',
                'magnet:?xt=urn:btih:abc', 'thunder://QUFodHRw', 'file:///C:/Windows/system32', 'blob:https://x.com/uuid', 'weird-scheme:payload', 'sms:10086']
    return out + specials


def main():
    rnd = random.Random(int(os.environ.get('PARITY_SEED', '20261124')))
    links = []
    for group, url, text, expect, type_sub in CASES:
        links.append({'u': url, 't': text or ''})
    for u in HOLDOUT_OK + HOLDOUT_SUS:
        links.append({'u': u, 't': ''})
    n_tranco = int(os.environ.get('PARITY_TRANCO', '20000'))
    if os.path.exists(TRANCO) and n_tranco:
        with open(TRANCO) as f:
            for i, row in enumerate(csv.reader(f)):
                if i >= n_tranco:
                    break
                links.append({'u': 'https://' + row[1] + '/', 't': ''})
    for u in gen_fuzz(rnd, int(os.environ.get('PARITY_FUZZ', '3000'))):
        links.append({'u': u, 't': ''})
    msgs = list(MESSAGES)
    fuzz_links = [x['u'] for x in links[-400:]]
    frag = ['你好', '【快递】您的包裹派送失败，请点击', '恭喜您中奖了，点击领取', '刷单兼职日结', '我是公安局的，你涉嫌洗钱', '验证码发给我',
            '明天下午班会', '老师带单稳赚不赔', '请勿告诉他人', '访问', '：', ' ', '\n', '，详情见']
    for _ in range(int(os.environ.get('PARITY_MSG_FUZZ', '600'))):
        parts = [rnd.choice(frag) for _ in range(rnd.randint(1, 4))]
        if rnd.random() < 0.8:
            parts.insert(rnd.randint(0, len(parts)), rnd.choice(fuzz_links))
        msgs.append(''.join(parts))
    json.dump({'links': links, 'messages': msgs}, open(os.path.join(HERE, 'corpus.json'), 'w', encoding='utf-8'), ensure_ascii=False)
    print('corpus: %d links, %d messages' % (len(links), len(msgs)))


if __name__ == '__main__':
    main()
