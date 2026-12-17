# -*- coding: utf-8 -*-
"""汇总准确性指标（误报/检出），输出到屏幕并写入 docs/TEST_REPORT_METRICS.md。

  python3 tools/metrics.py [--tranco /path/top-1m.csv] [--n 20000]

Tranco 热门域名榜（https://tranco-list.eu/）用来估计“正规网站被误报”的比例：
榜单前 N 名基本都是真实运营的网站（但也混有少量成人/盗版/广告跟踪域名，所以这是一个偏保守的误报上限估计）。
"""
import argparse
import collections
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from linkguard_core.analyzer import analyze_link  # noqa: E402
from linkguard_core.message import check_message  # noqa: E402
from link_cases import CASES  # noqa: E402
from samples import HOLDOUT_OK, HOLDOUT_SUS, MESSAGE_CASES  # noqa: E402

ALERT = ('suspicious', 'high')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tranco', default=os.environ.get('TRANCO_CSV', os.path.join(ROOT, 'top-1m.csv')))
    ap.add_argument('--n', type=int, default=20000)
    a = ap.parse_args()
    L = []

    legit = [c for c in CASES if c[3] in ('OK', 'SAFE', 'NOTE')]
    bad = [c for c in CASES if c[3] in ('SUS', 'HIGH')]
    lfp = sum(analyze_link(c[1], text=c[2])['level'] in ALERT for c in legit)
    bhit = sum(analyze_link(c[1], text=c[2])['level'] in ALERT for c in bad)
    L.append('| 回归样本库（插件 link_cases，调参时用过） | 正常/中性 %d 条，误报 %d | 诈骗/钓鱼 %d 条，检出 %d（%.1f%%） |' % (len(legit), lfp, len(bad), bhit, 100.0 * bhit / len(bad)))

    hfp = [u for u in HOLDOUT_OK if analyze_link(u)['level'] in ALERT]
    hmiss = [u for u in HOLDOUT_SUS if analyze_link(u)['level'] not in ALERT]
    L.append('| 盲测集（定稿后才写、未参与调参） | 正规 %d 条，误报 %d | 可疑 %d 条，检出 %d（%.1f%%） |' % (
        len(HOLDOUT_OK), len(hfp), len(HOLDOUT_SUS), len(HOLDOUT_SUS) - len(hmiss), 100.0 * (len(HOLDOUT_SUS) - len(hmiss)) / len(HOLDOUT_SUS)))

    mok = [t for t, e in MESSAGE_CASES if e == 'OK']
    msus = [t for t, e in MESSAGE_CASES if e == 'SUS']
    mfp = [t for t in mok if check_message(t)['level'] in ALERT]
    mmiss = [t for t in msus if check_message(t)['level'] not in ALERT]
    L.append('| 整段消息样本（v2.0 新增，写规则时同步编写） | 正常 %d 条，误报 %d | 诈骗 %d 条，检出 %d（%.1f%%） |' % (
        len(mok), len(mfp), len(msus), len(msus) - len(mmiss), 100.0 * (len(msus) - len(mmiss)) / len(msus)))

    tr_line, tr_fp = '', []
    if os.path.exists(a.tranco):
        cnt = collections.Counter()
        with open(a.tranco) as f:
            for i, row in enumerate(csv.reader(f)):
                if i >= a.n:
                    break
                r = analyze_link('https://' + row[1] + '/')
                cnt[r['level']] += 1
                if r['level'] in ALERT:
                    tr_fp.append((int(row[0]), row[1], r['level'], (r['reasons'] or [''])[0]))
        tr_line = '| Tranco 热门域名前 %d | 报“可疑/高度可疑” %d 个（%.2f%%）；其中高度可疑 %d | 未见异常 %d / 无法判断 %d / 注意 %d |' % (
            a.n, len(tr_fp), 100.0 * len(tr_fp) / a.n, cnt['high'], cnt['safe'], cnt['unknown'], cnt['notice'])
        L.append(tr_line)

    out = ['# 准确性指标（tools/metrics.py 自动生成）', '', '| 数据集 | 正常内容 | 诈骗/可疑内容 |', '|---|---|---|'] + L + ['']
    if hmiss:
        out += ['盲测集漏报：' + '、'.join(hmiss), '']
    if mfp:
        out += ['消息样本误报：' + '；'.join(mfp), '']
    if tr_fp:
        out += ['Tranco 前 %d 中被报警的域名（前 60 个）：' % a.n, '']
        out += ['- #%d %s → %s：%s' % x for x in tr_fp[:60]]
    text = '\n'.join(out) + '\n'
    print(text)
    with open(os.path.join(ROOT, 'docs', 'TEST_REPORT_METRICS.md'), 'w', encoding='utf-8') as f:
        f.write(text)


if __name__ == '__main__':
    main()
