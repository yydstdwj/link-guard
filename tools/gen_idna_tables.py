# -*- coding: utf-8 -*-
"""从 Python 自带的 stringprep（RFC 3454 / Unicode 3.2）生成 JS 版 nameprep 需要的表，保证 JS 与 Python 的 IDNA 编码一致。"""
import json
import stringprep
import sys


def ranges(pred):
    out = []
    start = None
    for cp in range(0x110000):
        ch = chr(cp)
        ok = pred(ch)
        if ok and start is None:
            start = cp
        elif not ok and start is not None:
            out.append([start, cp - 1])
            start = None
    if start is not None:
        out.append([start, 0x10FFFF])
    return out


def build():
    b1 = ranges(stringprep.in_table_b1)
    b2 = {}
    for cp in range(0x110000):
        ch = chr(cp)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        m = stringprep.map_table_b2(ch)
        if m != ch and ch.lower() == ch:  # 只需要“小写后仍存在”的字符（调用前已 lower()）
            b2[cp] = m
    prohibited = ranges(lambda c: any(f(c) for f in (stringprep.in_table_c12, stringprep.in_table_c22, stringprep.in_table_c3, stringprep.in_table_c4,
                                                      stringprep.in_table_c5, stringprep.in_table_c6, stringprep.in_table_c7, stringprep.in_table_c8,
                                                      stringprep.in_table_c9)))
    d1 = ranges(stringprep.in_table_d1)
    d2 = ranges(stringprep.in_table_d2)
    return {'b1': b1, 'b2': {str(k): v for k, v in b2.items()}, 'prohibited': prohibited, 'd1': d1, 'd2': d2}


if __name__ == '__main__':
    t = build()
    s = json.dumps(t, ensure_ascii=False, separators=(',', ':'))
    print({k: len(v) for k, v in t.items()}, len(s), file=sys.stderr)
    out = sys.argv[1] if len(sys.argv) > 1 else 'idna_tables.json'
    open(out, 'w', encoding='utf-8').write(s)
