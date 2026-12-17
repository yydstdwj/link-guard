# -*- coding: utf-8 -*-
"""生成网页端需要的两个文件：
  web/assets/engine.js  —— 由 engine_src/*.js 按文件名顺序拼接（JS 版检测引擎）
  web/assets/lg-data.js —— 由 linkguard_core/data/*.json + IDNA 表生成（window.LG_DATA）
规则库（JSON）只维护一份，改完 JSON 后运行：python3 tools/build_web.py
"""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import gen_idna_tables  # noqa: E402

DATA = os.path.join(ROOT, 'linkguard_core', 'data')
ASSETS = os.path.join(ROOT, 'web', 'assets')
IDNA_CACHE = os.path.join(ROOT, 'engine_src', 'idna_tables.json')


def load(name):
    with open(os.path.join(DATA, name), encoding='utf-8') as f:
        return json.load(f)


def main():
    os.makedirs(ASSETS, exist_ok=True)
    parts = sorted(glob.glob(os.path.join(ROOT, 'engine_src', '*.js')))
    js = ''.join(open(p, encoding='utf-8').read() for p in parts)
    open(os.path.join(ASSETS, 'engine.js'), 'w', encoding='utf-8').write(js)
    if not os.path.exists(IDNA_CACHE):
        open(IDNA_CACHE, 'w', encoding='utf-8').write(json.dumps(gen_idna_tables.build(), separators=(',', ':')))
    idna = json.load(open(IDNA_CACHE, encoding='utf-8'))
    data = {'rules': load('rules.json'), 'brands': load('brands.json'), 'sites': load('sites.json'), 'fraud': load('fraud.json'),
            'message_rules': load('message_rules.json'), 'idna': idna}
    body = json.dumps(data, ensure_ascii=False, separators=(',', ':'))
    out = ('/* 自动生成，请勿手改：python3 tools/build_web.py（数据源 linkguard_core/data/*.json） */\n'
           '(function (g) { g.LG_DATA = ' + body + '; })(typeof window !== "undefined" ? window : globalThis);\n')
    open(os.path.join(ASSETS, 'lg-data.js'), 'w', encoding='utf-8').write(out)
    print('engine.js %d bytes, lg-data.js %d bytes' % (len(js.encode()), len(out.encode())))


if __name__ == '__main__':
    main()
