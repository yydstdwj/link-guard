# -*- coding: utf-8 -*-
"""用 Python 核心跑一遍对拍语料，输出 py_out.json（给 js_compare.js 比对）。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
from linkguard_core.analyzer import analyze_link  # noqa: E402
from linkguard_core.message import check_message  # noqa: E402


def main():
    corpus = json.load(open(os.path.join(HERE, 'corpus.json'), encoding='utf-8'))
    links = [analyze_link(x['u'], text=x['t']) for x in corpus['links']]
    msgs = [check_message(t) for t in corpus['messages']]
    json.dump({'links': links, 'messages': msgs}, open(os.path.join(HERE, 'py_out.json'), 'w', encoding='utf-8'), ensure_ascii=False)
    print('py: %d links, %d messages' % (len(links), len(msgs)))


if __name__ == '__main__':
    main()
