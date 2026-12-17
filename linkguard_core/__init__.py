# -*- coding: utf-8 -*-
"""linkguard_core：反诈链接体检的共享检测核心（纯标准库，离线可用）。

同一份代码同时供：
  - AstrBot 插件 astrbot_plugin_link_guard（由 tools/sync_plugin.py 同步过去）；
  - 独立部署版的 Web 服务 server/app.py；
  - 纯前端离线版使用的 JS 移植（web/assets/engine.js，与本包做逐条对拍）。
"""
__version__ = '2.2.0'
