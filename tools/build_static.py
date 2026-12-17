# -*- coding: utf-8 -*-
"""生成纯离线静态版（一个文件夹，双击 index.html 即可用，也可放到任何静态网站空间 / GitHub Pages）。

  python3 tools/build_static.py [--config config/site.json] [--out static_site]

做的事：重新打包检测引擎（build_web.py）→ 复制 web/ → 用 site.json 生成 config.js（mode=static）。
静态版没有服务器，所以没有 /api/check、频率限制和统计；检测完全在浏览器里完成。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
PUBLIC_KEYS = ('site_title', 'org_name', 'logo', 'hotline_text', 'contact_text', 'footer_text', 'promo_url')


def config_js(cfg_path, mode):
    cfg = {}
    if os.path.exists(cfg_path):
        with open(cfg_path, encoding='utf-8') as f:
            cfg = json.load(f)
    pub = {k: cfg.get(k, '') for k in PUBLIC_KEYS}
    pub['stats_enabled'] = False
    pub['mode'] = mode
    head = ('/* 网页配置（%s）。可以直接用记事本改这里的文字，保存后刷新网页即可。\n'
            ' * 注意保留引号和逗号；改坏了可以从 config/site.json 重新生成：python3 tools/build_static.py */\n') % ('离线静态版' if mode == 'static' else '开发预览')
    return head + 'window.LG_CONFIG = ' + json.dumps(pub, ensure_ascii=False, indent=2) + ';\n'


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', default=os.path.join(ROOT, 'config', 'site.json'))
    ap.add_argument('--out', default=os.path.join(ROOT, 'static_site'))
    ap.add_argument('--no-rebuild', action='store_true')
    a = ap.parse_args(argv)
    if not a.no_rebuild:
        subprocess.check_call([sys.executable, os.path.join(ROOT, 'tools', 'build_web.py')])
    web = os.path.join(ROOT, 'web')
    with open(os.path.join(web, 'config.js'), 'w', encoding='utf-8') as f:  # 直接打开 web/index.html 时用
        f.write(config_js(a.config, 'static'))
    if os.path.exists(a.out):
        shutil.rmtree(a.out)
    shutil.copytree(web, a.out, ignore=shutil.ignore_patterns('.*', '__pycache__'))
    cfg_dir = os.path.dirname(os.path.abspath(a.config))
    imgs = [x for x in os.listdir(cfg_dir) if os.path.splitext(x)[1].lower() in ('.png', '.jpg', '.jpeg', '.svg', '.webp', '.gif')]
    if imgs:  # config/ 里的 logo 等图片 -> custom/
        os.makedirs(os.path.join(a.out, 'custom'), exist_ok=True)
        for x in imgs:
            shutil.copyfile(os.path.join(cfg_dir, x), os.path.join(a.out, 'custom', x))
    with open(os.path.join(a.out, 'config.js'), 'w', encoding='utf-8') as f:
        f.write(config_js(a.config, 'static'))
    with open(os.path.join(a.out, 'README.txt'), 'w', encoding='utf-8') as f:
        f.write('反诈链接体检 · 离线静态版\n\n'
                '用法：\n'
                '  1. 直接双击 index.html，用浏览器打开即可使用（完全离线，不联网）。\n'
                '  2. 或把整个文件夹上传到任意静态网站空间（学校官网服务器、Nginx、GitHub Pages 等），访问 index.html。\n\n'
                '修改学校/派出所名称、热线文字：用记事本打开 config.js 修改引号里的文字。\n'
                'Logo：把图片放进 custom 文件夹（没有就新建），在 config.js 的 "logo" 里填 "custom/文件名.png"。\n'
                '防骗知识卡片和测验题：assets/content.js。\n\n'
                '说明：静态版没有服务器，检测全部在浏览器里完成，不上传任何内容。\n'
                '需要较新的浏览器（iOS 16.4+ / 安卓 Chrome 内核 64+ / 电脑版 Chrome、Edge、Firefox 新版）。\n')
    total = sum(os.path.getsize(os.path.join(d, x)) for d, _, fs in os.walk(a.out) for x in fs)
    print('静态版已生成：%s（%d 个文件，%.1f KB）' % (a.out, sum(len(fs) for _, _, fs in os.walk(a.out)), total / 1024))


if __name__ == '__main__':
    main()
