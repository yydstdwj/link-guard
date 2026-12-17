# -*- coding: utf-8 -*-
"""打包发布：link_guard_deploy_v<版本>.zip（完整部署包）和 link_guard_offline_v<版本>.zip（只含离线静态版）。只用标准库 zipfile。
用法：python3 tools/make_zip.py [输出目录]（默认是项目的上一级目录）
"""
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.dirname(ROOT)
sys.path.insert(0, ROOT)
from linkguard_core import __version__  # noqa: E402
SKIP_DIRS = {'__pycache__', '.git', 'node_modules'}
SKIP_FILES = {os.path.join('tests', 'parity', 'corpus.json'), os.path.join('tests', 'parity', 'py_out.json')}
EXEC = {'start.sh'}


def add_tree(z, src, arc_root, rel_base):
    n = 0
    for d, dirs, files in os.walk(src):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            full = os.path.join(d, f)
            rel = os.path.relpath(full, rel_base)
            if rel in SKIP_FILES or f.endswith(('.pyc', '.zip')):
                continue
            arc = arc_root + '/' + os.path.relpath(full, src).replace(os.sep, '/')
            if not all(ord(c) < 128 for c in arc):
                raise SystemExit('文件名必须是英文：' + arc)
            zi = zipfile.ZipInfo.from_file(full, arc)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = ((0o755 if f in EXEC else 0o644) | 0o100000) << 16
            with open(full, 'rb') as fh:
                z.writestr(zi, fh.read(), compresslevel=9)
            n += 1
    return n


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    out_dir = os.path.abspath(argv[0]) if argv else OUT_DIR
    os.makedirs(out_dir, exist_ok=True)
    full = os.path.join(out_dir, 'link_guard_deploy_v%s.zip' % __version__)
    with zipfile.ZipFile(full, 'w') as z:
        n1 = add_tree(z, ROOT, 'link_guard_deploy', ROOT)
    off = os.path.join(out_dir, 'link_guard_offline_v%s.zip' % __version__)
    with zipfile.ZipFile(off, 'w') as z:
        n2 = add_tree(z, os.path.join(ROOT, 'static_site'), 'link_guard_offline', os.path.join(ROOT, 'static_site'))
    for p, n in ((full, n1), (off, n2)):
        with zipfile.ZipFile(p) as z:
            bad = z.testzip()
        print('%s  %d 个文件  %.1f KB  %s' % (p, n, os.path.getsize(p) / 1024, '校验通过' if bad is None else '损坏：' + bad))


if __name__ == '__main__':
    sys.exit(main())
