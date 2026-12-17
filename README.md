# 反诈链接体检 · 部署版 v2.2.0

面向学校、派出所的反诈宣传工具：学生把**可疑链接**或**整段短信/聊天消息**粘贴进网页，立即看到
**风险等级、通俗原因和防骗建议**，另有防骗知识卡片和小测验。检测规则与 AstrBot 插件
`astrbot_plugin_link_guard` 同源（`linkguard_core`），网页里的 JS 引擎与 Python 版逐字段对拍一致。

- 永远不说“安全”：五档结果为 高度可疑 / 可疑 / 注意 / 未见异常 / 无法判断。
- 默认不写访问日志、不保存输入；新式浏览器在手机本地检测，内容不出手机。
- 匿名统计默认关闭，开启后也只有“各档位次数”。
- 零依赖：服务器只用 Python 标准库；离线版是纯静态文件。

## 三种部署方式

| 方式 | 命令 | 说明 |
|---|---|---|
| A. Docker | `docker compose up -d` | 打开 `http://服务器IP:8080/`。改主机端口：`LG_HOST_PORT=80 docker compose up -d`。拉不到镜像：`--build-arg BASE_IMAGE=<镜像源>/library/python:3.12-slim` |
| B. 一键脚本 | Windows 双击 `start.bat`；Linux/macOS `bash start.sh` | 需要 Python 3.8+（已在 3.8 / 3.9 / 3.12 / 3.13 上验证结果一致）。可加 `--port 9000` |
| C. 离线静态版 | 打开 `static_site/index.html` | 一个文件夹，`file://` 双击即用，或上传到任意静态空间/学校官网/GitHub Pages。重新生成：`python3 tools/build_static.py` |

一页纸的图文说明见 `promo/deploy_guide.pdf`。

## 管理员配置 `config/site.json`

| 字段 | 作用 |
|---|---|
| `org_name` | 页面顶部单位名，如 “XX中学 × XX派出所” |
| `logo` | 把图片放进 `config/`，填 `custom/logo.png` |
| `hotline_text` / `contact_text` / `footer_text` | 热线说明、学校保卫处或社区民警电话、页脚 |
| `promo_url` | 海报二维码指向的网址 |
| `stats_enabled` | 匿名统计（默认 `false`） |
| `server.port` / `rate_limit_per_minute` / `trust_proxy` / `max_body_bytes` | 端口、每 IP 每分钟次数（默认 **240**，30 会让整班学生共用一个出口时被限流）、是否信任反向代理的 X-Forwarded-For、请求体上限（默认 65536 字节：5000 个汉字即使按 `\uXXXX` 转义发送也放得下；正文仍会截到 5000 字） |

防骗知识卡片和测验题在 `web/assets/content.js`，可直接增删。

## 接口

- `POST /api/check`，`{"text": "链接或整段消息"}` → `{kind, level, label, summary, links[], redflags[], categories[], tips[], ...}`；超限返回 429 + `Retry-After`。
- `GET /api/config`、`GET /healthz`；`GET /api/stats`（仅在开启统计时）。

## 宣传物料

```
python3 tools/make_promo.py            # 用 promo_url 生成 promo/poster.pdf 和 promo/deploy_guide.pdf
python3 tools/make_promo.py --url https://你的网址/
```
需要本机有 Chrome/Edge；没有就改 `promo/promo_config.js` 后用浏览器打开 `promo/poster.html` 打印（A4、无边距、勾选背景图形）。

## 测试

```
python3 -m unittest discover -s tests      # 核心、服务器、静态版、Python↔JS 对拍（需 Node）、真实浏览器（需 Chrome）
python3 tools/metrics.py                   # 误报/检出指标（Tranco 部分需要 top-1m.csv）
```

## 目录

```
linkguard_core/   检测核心（Python，插件与服务器共用）+ data/*.json 规则库
engine_src/       JS 引擎源码（逐行移植）→ tools/build_web.py 打包到 web/assets/engine.js、lg-data.js
web/              网页（服务器版和离线版共用同一套前端）
server/app.py     网页服务（标准库 ThreadingHTTPServer）
static_site/      生成好的离线静态版
promo/            海报、部署说明（HTML 源 + PDF）
tools/            build_web / build_static / make_promo / metrics / sync_plugin（把核心同步回插件）
tests/            测试与对拍
```

检测规则常量（高危词、校园词、高风险后缀、品牌短词、官方白名单、权重、拼音诱导词、警示语境词表）从 v2.1.0 起只放在
`linkguard_core/data/rules.json` 一处，Python 和 JS 读同一份；`tests/test_rules_shared.py` 会检查两边是否一致、有没有人又在源码里写死一份。
更新记录见 `CHANGELOG.md`。

改了 `linkguard_core` 之后：`python3 tools/build_web.py`（重建 JS 数据）→ `python3 tools/sync_plugin.py`（同步插件）→ 跑测试。

## 开源协议 / License

本项目采用 **CC BY-NC-SA 4.0（署名-非商业性使用-相同方式共享 4.0）** 协议（见 [`LICENSE`](LICENSE)）。

- **允许**：个人学习、研究、非商业用途使用和二次开发（修改/衍生）。
- **禁止**：任何形式的商业化使用（商用），以及将修改后的版本私有闭源或用于商业盈利（衍生作品须保留署名并以相同协议开源）。

This project is licensed under **CC BY-NC-SA 4.0 (Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International)**.

- **Allowed**: personal study, research, non-commercial use, and modification / derivative works for non-commercial purposes, with attribution.
- **Not allowed**: any commercial use, or making modified versions private/closed-source or using them for commercial profit. Derivative works must keep attribution and be shared under the same license.

第三方组件 `promo/qrcode.js` 的许可见 `THIRD_PARTY_NOTICES.txt`。
