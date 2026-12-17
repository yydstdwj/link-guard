# -*- coding: utf-8 -*-
"""生成宣传物料：promo/poster.pdf（A4 海报，二维码指向 config/site.json 的 promo_url）和 promo/deploy_guide.pdf（一页部署说明）。

  python3 tools/make_promo.py [--config config/site.json] [--url 覆盖二维码网址]

需要本机有 Chrome / Chromium / Edge（用它的无头模式“打印成 PDF”）。没有的话：
改 promo/promo_config.js，用浏览器打开 promo/poster.html，手动打印成 PDF（A4、无边距、勾选背景图形）。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMO = os.path.join(ROOT, 'promo')
CANDIDATES = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'msedge', 'chrome',
              r'C:\Program Files\Google\Chrome\Application\chrome.exe', r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
              '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']


def find_browser():
    for c in CANDIDATES:
        p = shutil.which(c) or (c if os.path.isfile(c) else None)
        if p:
            return p
    return None


def print_pdf(browser, html, pdf):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from _cdp_pdf import html_to_pdf
    html_to_pdf(browser, html, pdf)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', default=os.path.join(ROOT, 'config', 'site.json'))
    ap.add_argument('--url')
    a = ap.parse_args(argv)
    with open(a.config, encoding='utf-8') as f:
        cfg = json.load(f)
    url = a.url or cfg.get('promo_url') or ''
    if not url.startswith(('http://', 'https://')):
        print('promo_url 需要以 http:// 或 https:// 开头：%r' % url)
        return 1
    logo = ''
    lg = cfg.get('logo') or ''
    if lg.startswith('custom/'):
        src = os.path.join(os.path.dirname(os.path.abspath(a.config)), lg[len('custom/'):])
        if os.path.isfile(src):
            logo = 'logo' + os.path.splitext(src)[1].lower()
            shutil.copyfile(src, os.path.join(PROMO, logo))
    promo = {'promo_url': url, 'org_name': cfg.get('org_name', ''), 'logo_file': logo}
    with open(os.path.join(PROMO, 'promo_config.js'), 'w', encoding='utf-8') as f:
        f.write('/* 海报配置：改这里的网址/名称后，用浏览器打开 poster.html 打印，或运行 python3 tools/make_promo.py */\n')
        f.write('window.PROMO = ' + json.dumps(promo, ensure_ascii=False, indent=2) + ';\n')
    b = find_browser()
    if not b:
        print('没找到 Chrome/Edge，已更新 promo/promo_config.js；请用浏览器打开 promo/poster.html 手动打印成 PDF。')
        return 0
    print_pdf(b, os.path.join(PROMO, 'poster.html'), os.path.join(PROMO, 'poster.pdf'))
    print_pdf(b, os.path.join(PROMO, 'guide.html'), os.path.join(PROMO, 'deploy_guide.pdf'))
    print('已生成 promo/poster.pdf（二维码 → %s）和 promo/deploy_guide.pdf' % url)
    return 0


if __name__ == '__main__':
    sys.exit(main())
