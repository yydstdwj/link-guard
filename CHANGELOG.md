# 更新记录

## v2.2.0（2026-12-17）

开源发布版。Python 与 JS 两个引擎同步修改，对拍逐字段一致。

### 检测增强（少见/隐藏的钓鱼链接）
- 主机部分的全角点「。．｡」在直接调用 `analyze_link()` 时也当作点，`https://www。icbc-pay。top/` 不再漏判。
- 已知跳转页（如 `google.com/url?q=`）上的 `q/adurl/imgurl` 参数也按跳转目标分析；跳转参数新增 `gourl/toasturl/tu/returl/tourl`。
- 用十进制/十六进制/八进制写的内网 IP（如 `http://0xC0A80101/`）同样计入“IP 混淆”，由“注意”升为“可疑”。
- 多层编码（`%25…`）后藏着另一个网址时加 `HIDDEN_URL`。
- 发票/退税/快递/退款/客服/公检法等冒充类词 + 常被滥用后缀时加 `FRAUD_TLD`，`www.fapiao-chaxun.top` 由“注意”升为“可疑”；政务类词补充 `dzfp/dianzifapiao`，高风险后缀补充 `xin`。
- Markdown `[显示网址](真实网址)` 和 HTML `<a href=真实网址>显示网址</a>` 中两者域名不一致时，整段消息判“高度可疑”；Markdown 链接里的两个网址分开提取。
- 零宽字符/方向控制符：提取前去掉，域名里夹带时加 `INVISIBLE_CHAR`，消息中链接夹带时加红旗。
- 纯 IPv6 链接在整段消息中不再被跳过。
- 新增 100 条网站基准 `tests/bench100.py` / `tests/test_bench.py`（50 条正规 + 50 条钓鱼/隐藏链接，含 JS 对拍）。

### 开源整理
- 新增 CC BY-NC-SA 4.0 `LICENSE`；README 增加开源协议说明。
- `tools/sync_plugin.py` 同时同步 `tests/link_cases.py`。
- 版本号统一为 2.2.0（数据文件、引擎、镜像标签）。
- 去掉测试脚本里写死的本机路径，改为 `TRANCO_CSV` 环境变量或仓库根目录的 `top-1m.csv`。

## v2.1.0（2026-12-01）

在 v2.0.0 基础上做的安全/准确性修复和维护性改造。Python 与 JS 两个引擎同步修改，对拍逐字段一致。

### 安全与稳定（F01–F16，详见审查报告）
- 空格拼接把官网后面的中文拼进域名、官网被判高度可疑（F02）等误判修复；JS 补齐与 Python 不一致的 6 个词（F01）。
- IP 写法补全：`127.1`、`0x7f.1`、`192.168.1`、`017700000001`、末尾带点的 IP；`::ffff:` 映射地址按内网处理（F08、F09）。
- 网页服务：请求体残留导致的请求走私、`Transfer-Encoding`（返回 411）、负数 Content-Length（返回 400）、所有 ≥400 响应关闭连接（F12、F13）；
  `trust_proxy` 时只取 X-Forwarded-For 最右一项（F14）；限流表设上限 50000 个 IP 并节流清理（F15）；stderr 不再打印客户端 IP 和请求行（F16）。
- 其余见审查报告 F03–F07、F10、F11。

### 准确性
- 可选拼音品牌补丁并入：品牌短词与拼音诱导词（weitou、zhuli、kanjia、fanxian…）用连字符拼在一起时按仿冒处理，
  `ems-weitou.xyz`、`pdd-zhuli.cc` 由“注意”变为“高度可疑”。
- F17：旧规则里 ≤3 个字母的品牌词（jd、ccb、boc、qq、gov）不再做子串匹配，改为按词块匹配
  （词块等于品牌词，或以它开头/结尾且另一半是诱导词）。`jdsports.com`、`unibocconi.it`、`ccbill.com`、`qqq.com`、
  `govtech.com`、`govdelivery.com` 等不再被说成“疑似仿冒”。`zhengwu`/`zhengfu` 仍按子串匹配。
- F18：“域名过长”“子域名层级过多”不再把 `www.`/`m.`/`wap.` 和 `.com.cn` 这类二级后缀算进去；
  长度看最长的一段，层级看去掉 www 后还剩几层子域（≥2 层才算多）。
  副作用：盲测集里 `www.fapiao-chaxun.top` 原先靠 `www.` 凑够“过长”才到“可疑”，现在是“注意”35 分
  （不带 www 的 `fapiao-chaxun.top` 在 v2.0.0 本来就是“注意”），测试期望已相应改为 NOTE。

### 配置与部署
- F19：`max_body_bytes` 默认 16384 → 65536，5000 个汉字即使按 `\uXXXX` 转义发送（约 30KB）也放得下；
  超过仍返回 413，正文仍截到 5000 字。
- F20：`/custom/` 额外拒绝 `:`、`%`、控制字符（Windows 盘符 `C:logo.png`、NTFS 流 `a.png:x`），并用 realpath 确认文件在 config 目录内。
- F21：代码内置默认限流 30 → 240 次/分钟，与 README 和 `config/site.json` 一致；启动时打印实际生效的限流值、请求体上限和配置文件路径。

### 维护性
- 规则常量（高危词、校园词、高风险后缀、二级后缀、品牌词、官方白名单、权重、话术类别权重、拼音诱导词、警示语境词表、
  已知后缀等）集中到 `linkguard_core/data/rules.json`，`rules.py` 与 JS 引擎（`build_web.py` 打进 `lg-data.js`）共用。
  文件缺失时直接报错，不会悄悄变成“什么都不报”。
- 新增 `tests/test_rules_shared.py`：检查 Python 常量、`lg-data.js`（网页版和离线版）里嵌入的规则、JS 实际生效的常量三者一致，
  并检查源码里没有再写死一份词表。
- 新增 `tests/test_server.py::TestServerV210`（默认值、5000 字转义请求体、`/custom/` 盘符/流）。
- `tools/sync_plugin.py` 同步清单加入 `data/rules.json`（插件更新时必须带上这个文件）。
- `tools/make_zip.py` 文件名带版本号，可指定输出目录。

### 已知未改
- 高危关键词 `pao`、`shao`、`fuwu`、`zhongxin` 仍是子串匹配，`shaolin.org`、`paoxiaoche.com` 仍是“注意”（只有“注意”档，不报警）。
- `192.168.1.50:8080/login`（内网 IP 登录页）仍判“注意”，属有意为之（校园内网系统很多）。
