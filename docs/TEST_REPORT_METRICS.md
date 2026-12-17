# 准确性指标（tools/metrics.py 自动生成）

| 数据集 | 正常内容 | 诈骗/可疑内容 |
|---|---|---|
| 回归样本库（插件 link_cases，调参时用过） | 正常/中性 260 条，误报 0 | 诈骗/钓鱼 144 条，检出 144（100.0%） |
| 盲测集（定稿后才写、未参与调参） | 正规 80 条，误报 0 | 可疑 55 条，检出 53（96.4%） |
| 整段消息样本（v2.0 新增，写规则时同步编写） | 正常 20 条，误报 0 | 诈骗 20 条，检出 20（100.0%） |
| Tranco 热门域名前 20000 | 报“可疑/高度可疑” 104 个（0.52%）；其中高度可疑 5 | 未见异常 870 / 无法判断 17956 / 注意 1070 |

盲测集漏报：http://192.168.1.50:8080/login、https://www.fapiao-chaxun.top/

Tranco 前 20000 中被报警的域名（前 60 个）：

- #286 chatgpt.site → suspicious：域名带有「OpenAI」字样，但并不是OpenAI官方域名（官方是 openai.com、chatgpt.com）
- #436 kwai-pro.com → suspicious：域名带有「快手」字样，但并不是快手官方域名（官方是 kuaishou.com、gifshow.com）
- #1773 xn--42cf7cgd7gxbd4m7c.cc → suspicious：使用高风险后缀 .cc
- #1850 hikvision-cctv.su → suspicious：域名带有「央视」字样，但并不是央视官方域名（官方是 cctv.com、cctv.cn）
- #2334 googll.store → suspicious：「googll」和「google」只差一两个字母，疑似拼写仿冒「谷歌」，官方域名是 google.com、google.com.hk
- #2932 apple-dns.cn → suspicious：域名带有「苹果」字样，但并不是苹果官方域名（官方是 apple.com、icloud.com）
- #4252 tiktok-row.net → suspicious：域名带有「TikTok」字样，但并不是TikTok官方域名（官方是 tiktok.com）
- #5335 tiktok-minis.us → suspicious：域名带有「TikTok」字样，但并不是TikTok官方域名（官方是 tiktok.com）
- #5336 kwaipay.app → suspicious：域名带有「快手」字样，但并不是快手官方域名（官方是 kuaishou.com、gifshow.com）
- #5338 huaweicloud-dns.com → suspicious：域名带有「华为」字样，但并不是华为官方域名（官方是 huawei.com、hicloud.com）
- #5398 minecraftservices.com → suspicious：域名带有「我的世界」字样，但并不是我的世界官方域名（官方是 minecraft.net、mojang.com）
- #5399 kwai-pay.com → high：域名带有「快手」字样，但并不是快手官方域名（官方是 kuaishou.com、gifshow.com）
- #5538 ext-twitch.tv → suspicious：域名带有「Twitch」字样，但并不是Twitch官方域名（官方是 twitch.tv）
- #5584 facebook-hardware.com → suspicious：域名带有「Meta/Facebook」字样，但并不是Meta/Facebook官方域名（官方是 facebook.com、fb.com）
- #5819 sohu01.com → suspicious：域名带有「搜狐」字样，但并不是搜狐官方域名（官方是 sohu.com）
- #5908 binance.info → suspicious：域名带有「币安」字样，但并不是币安官方域名（官方是 binance.com、binance.us）
- #6026 wal-mart.com → suspicious：域名带有「沃尔玛」字样，但并不是沃尔玛官方域名（官方是 walmart.com、walmart.ca）
- #6057 xn--ngstr-lra8j.com → suspicious：域名用了国际化字符（xn--），浏览器里显示的可能是「ångströ.com」——这类域名常用“长得一样的外文字母”冒充大站
- #6377 microsoft365.com → suspicious：域名带有「微软」字样，但并不是微软官方域名（官方是 microsoft.com、live.com）
- #6476 tencent-cloud.com → suspicious：域名带有「腾讯QQ」字样，但并不是腾讯QQ官方域名（官方是 qq.com、qzone.com）
- #6627 crowncoinscasino.com → suspicious：域名里带有博彩赌博类常见词
- #6856 cloudflare-gateway.com → suspicious：域名带有「Cloudflare」字样，但并不是Cloudflare官方域名（官方是 cloudflare.com、cloudflareclient.com）
- #6888 apple-mapkit.com → suspicious：域名带有「苹果」字样，但并不是苹果官方域名（官方是 apple.com、icloud.com）
- #6943 amazon-dss.com → suspicious：域名带有「亚马逊」字样，但并不是亚马逊官方域名（官方是 amazon.com、amazon.cn）
- #6949 p7cloud.net → suspicious：域名带有「pCloud」字样，但并不是pCloud官方域名（官方是 pcloud.com）
- #7485 atlassian-dev.net → suspicious：域名带有「Atlassian」字样，但并不是Atlassian官方域名（官方是 atlassian.com、atlassian.net）
- #7707 trycloudflare.com → suspicious：Cloudflare临时隧道 是临时的内网穿透地址，正规服务几乎不会用它对外提供网站
- #7805 sex-studentki.live → suspicious：域名里带有色情引流/裸聊类常见词
- #7984 rakuten-bank.co.jp → suspicious：域名带有「乐天」字样，但并不是乐天官方域名（官方是 rakuten.co.jp、rakuten.com）
- #8009 lotterypost.com → suspicious：域名里带有博彩赌博类常见词
- #8454 rakuten-card.co.jp → suspicious：域名带有「乐天」字样，但并不是乐天官方域名（官方是 rakuten.co.jp、rakuten.com）
- #8618 hot-sex-tube.com → suspicious：域名里带有色情引流/裸聊类常见词
- #8651 filedownload-csw-lenovo.com → high：域名带有「联想」字样，但并不是联想官方域名（官方是 lenovo.com）
- #8823 twittervideodownloader.com → suspicious：域名带有「X(推特)」字样，但并不是X(推特)官方域名（官方是 x.com、twitter.com）
- #8881 yandex-team.ru → suspicious：域名带有「Yandex」字样，但并不是Yandex官方域名（官方是 yandex.com、yandex.ru）
- #9315 dhlottery.co.kr → suspicious：域名里带有博彩赌博类常见词
- #9558 xn----ztbcbceder.net → suspicious：连字符过多
- #9687 arabic-porn-tube.com → suspicious：域名里带有色情引流/裸聊类常见词
- #9774 mobile-tracker-free.com → suspicious：连字符过多
- #9895 free-dating4you.com → suspicious：域名里带有杀猪盘/情感交友诈骗类常见词
- #9993 doujin-freee.cc → suspicious：「doujin」和「douyin」只差一两个字母，疑似拼写仿冒「抖音」，官方域名是 douyin.com、iesdouyin.com
- #10007 66lottery.vip → suspicious：域名里带有博彩赌博类常见词
- #10033 samsung-gamelauncher.com → suspicious：域名带有「三星」字样，但并不是三星官方域名（官方是 samsung.com、samsungelectronics.com）
- #10129 lotterysambadresult.in → suspicious：域名里带有博彩赌博类常见词
- #10135 keralalotterytoday.com → suspicious：域名里带有博彩赌博类常见词
- #10196 nagalandstatelottery.in → suspicious：域名里带有博彩赌博类常见词
- #10227 h1cloud.net → suspicious：「h1cloud」是把「hicloud」里的字母换成了形近字符（如 1→l、0→o、rn→m），疑似仿冒「华为」，官方域名是 huawei.com、hicloud.com
- #10472 dmitriy-mevedev-tor.top → suspicious：连字符过多
- #10803 huaweicloud-dns.cn → suspicious：域名带有「华为」字样，但并不是华为官方域名（官方是 huawei.com、hicloud.com）
- #10890 amazon.work → suspicious：域名带有「亚马逊」字样，但并不是亚马逊官方域名（官方是 amazon.com、amazon.cn）
- #11035 canva.link → suspicious：域名带有「Canva」字样，但并不是Canva官方域名（官方是 canva.com、canva.site）
- #11177 google.cf → suspicious：域名带有「谷歌」字样，但并不是谷歌官方域名（官方是 google.com、google.com.hk）
- #11224 images-amazon.com → suspicious：域名带有「亚马逊」字样，但并不是亚马逊官方域名（官方是 amazon.com、amazon.cn）
- #11335 google.tk → suspicious：域名带有「谷歌」字样，但并不是谷歌官方域名（官方是 google.com、google.com.hk）
- #11373 google.ml → suspicious：域名带有「谷歌」字样，但并不是谷歌官方域名（官方是 google.com、google.com.hk）
- #11449 chatgpt-team.site → suspicious：域名带有「OpenAI」字样，但并不是OpenAI官方域名（官方是 openai.com、chatgpt.com）
- #11455 microsoftonline-p.com → suspicious：域名带有「微软」字样，但并不是微软官方域名（官方是 microsoft.com、live.com）
- #11591 disney-plus.net → suspicious：域名带有「迪士尼+」字样，但并不是迪士尼+官方域名（官方是 disneyplus.com、disney.com）
- #11667 pangolin-sdk-toutiao.com → high：域名带有「字节跳动」字样，但并不是字节跳动官方域名（官方是 bytedance.com、toutiao.com）
- #11857 google.ga → suspicious：域名带有「谷歌」字样，但并不是谷歌官方域名（官方是 google.com、google.com.hk）
