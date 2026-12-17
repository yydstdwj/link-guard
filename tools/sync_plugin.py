# -*- coding: utf-8 -*-
"""把 linkguard_core（唯一的规则/检测源码）同步进 AstrBot 插件目录。
AstrBot 插件必须自包含，所以采用"复制+校验"而不是包依赖。
用法：
  python3 tools/sync_plugin.py [插件目录]          # 复制
  python3 tools/sync_plugin.py --check [插件目录]  # 只校验是否一致（不一致退出码 1）
"""
import filecmp
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.path.join(ROOT, 'linkguard_core')
SHARED = ['analyzer.py', 'library.py', 'score.py', 'rules.py', 'resolver.py',
          'data/brands.json', 'data/sites.json', 'data/fraud.json',
          'data/rules.json']  # v2.1.0：rules.py 改为读 data/rules.json，插件里缺这个文件会直接报错
# 核心以外、插件也要带的文件：(本仓库相对路径, 插件内相对路径)。v2.2.0：补上链接回归样本 tests/link_cases.py，
# 之前只同步核心，插件里的 tests/link_cases.py 会和核心的期望值脱节。
EXTRA = [('tests/link_cases.py', 'tests/link_cases.py')]


def main(argv):
    check = '--check' in argv
    args = [a for a in argv if not a.startswith('--')]
    plugin = args[0] if args else os.path.join(os.path.dirname(ROOT), 'astrbot_plugin_link_guard')
    if not os.path.exists(os.path.join(plugin, 'main.py')):
        print('找不到插件目录：' + plugin)
        return 2
    diff = []
    pairs = [(os.path.join(CORE, f), f) for f in SHARED] + [(os.path.join(ROOT, s), d) for s, d in EXTRA]
    for src, f in pairs:
        dst = os.path.join(plugin, f)
        if not (os.path.exists(dst) and filecmp.cmp(src, dst, shallow=False)):
            diff.append(f)
            if not check:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(src, dst)
    if check:
        print('一致' if not diff else '不一致：' + ', '.join(diff))
        return 1 if diff else 0
    print('已同步 %d 个文件：%s' % (len(diff), ', '.join(diff) or '（无变化）'))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
