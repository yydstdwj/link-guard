# -*- coding: utf-8 -*-
"""测试样本：
  HOLDOUT_OK / HOLDOUT_SUS —— v1.1.0 的盲测集（调参结束后才写的样本，未参与调参）；
  MESSAGE_CASES —— v2.0 新增的整段短信/聊天样本（期望 OK=未见异常/无法判断/注意，SUS=可疑/高度可疑）。
短信样本为根据公安部公布的常见诈骗类型改写的示例文本，号码、链接均为虚构。
"""
HOLDOUT_OK = [
'https://www.jd.com/','https://item.jd.com/100012043978.html','https://detail.tmall.com/item.htm?id=123','https://m.taobao.com/','https://www.12306.cn/index/',
'https://www.icbc.com.cn/','https://www.cmbchina.com/','https://github.com/torvalds/linux','https://stackoverflow.com/questions/1','https://www.reddit.com/r/python/',
'https://www.bbc.com/news','https://www.nytimes.com/','https://docs.python.org/3/','https://www.mozilla.org/zh-CN/firefox/','https://www.rust-lang.org/',
'https://arxiv.org/abs/1706.03762','https://www.zhihu.com/question/123','https://www.douban.com/group/','https://juejin.cn/post/7000000','https://www.cnblogs.com/x/p/1.html',
'https://blog.csdn.net/u/article/details/1','https://www.runoob.com/python/','https://www.gov.cn/zhengce/','https://www.moe.gov.cn/','https://www.tsinghua.edu.cn/',
'https://store.steampowered.com/app/730','https://www.nintendo.com/','https://www.ea.com/games','https://www.epicgames.com/store','https://www.taptap.cn/app/1',
'https://music.163.com/#/song?id=1','https://y.qq.com/n/ryqq/songDetail/1','https://www.ximalaya.com/','https://www.kugou.com/','https://www.iqiyi.com/v_1.html',
'https://v.qq.com/x/cover/abc.html','https://www.mgtv.com/b/1/2.html','https://www.youku.com/','https://www.netflix.com/title/80100172','https://www.twitch.tv/directory',
'https://www.booking.com/hotel/cn/x.html','https://www.ctrip.com/','https://www.fliggy.com/','https://www.airbnb.com/rooms/123','https://www.agoda.com/',
'https://www.sf-express.com/','https://www.ems.com.cn/','https://www.cainiao.com/','https://www.zto.com/','https://www.yto.net.cn/',
'https://www.apple.com/cn/iphone/','https://support.apple.com/zh-cn/HT201222','https://www.huawei.com/cn/','https://www.mi.com/','https://www.oppo.com/cn/',
'https://example.com/','https://example.org/path?x=1','https://httpbin.org/get','https://www.wikipedia.org/','https://zh.wikipedia.org/wiki/%E4%B8%AD%E5%9B%BD',
'https://www.paypal.com/signin','https://www.alipay.com/','https://auth.alipay.com/login/index.htm','https://pay.weixin.qq.com/','https://mp.weixin.qq.com/s/xxxx',
'https://docs.google.com/document/d/1/edit','https://drive.google.com/file/d/1/view','https://www.dropbox.com/s/abc/f.pdf','https://pan.baidu.com/s/1abcdEF','https://www.aliyundrive.com/s/abc',
'https://discord.com/invite/abc','https://t.me/durov','https://www.facebook.com/','https://twitter.com/jack','https://www.linkedin.com/in/x',
'https://open.spotify.com/track/1','https://www.pixiv.net/artworks/1','https://www.nicovideo.jp/watch/sm9','https://www.naver.com/','https://www.yahoo.co.jp/',
]
HOLDOUT_SUS = [
'https://paypa1.com/signin','https://secure-paypal-verify.top/login','https://apple-id-locked.xyz/verify','https://www.icbc-bank-update.cc/','https://cmbchina.vip/jifen',
'https://taobao.com.refund-center.top/','https://jd.com@evil-site.xyz/pay','http://192.168.1.50:8080/login','http://45.12.34.56/bank/login.html','https://xn--pple-43d.com/',
'https://weixin-zhifu.icu/','https://alipay-anquan.cn.com/','https://www.gov-cn-refund.top/','https://zhengfu-butie.xyz/','https://12306-tuipiao.top/',
'https://sf-express-kefu.vip/pay','https://ems-weitou.xyz/','https://jd-baitiao-tixian.com/','https://tmall-kefu-tuikuan.top/','https://pdd-zhuli.cc/',
'https://steamcommunity.com.trade-offer.top/','https://steamcomunity.com/gift','https://discord-nitro-free.xyz/','https://disc0rd.gift/','https://epicgames-giveaway.top/',
'https://metamask-wallet-verify.io.xyz/','https://binance-airdrop-claim.top/','https://usdt-jiangli.xyz/','https://tronlink-update.top/','https://uniswap-claim.cc/',
'https://dingtalk-kefu.xyz/','https://feishu-login.top/','https://qq-anquan-zhongxin.com/','https://wechat-kefu.cn.com/service','https://bank-of-china-jifen.top/',
'https://paypal.com.security-check.site/','https://login.microsoftonline.com.evil.xyz/','https://office365-verify.top/','https://netflix-billing-update.xyz/','https://amazon-order-confirm.top/',
'https://bit.ly.verify-account.top/','https://goo.gl.fake-bank.xyz/','https://a1b2c3d4e5.top/login','https://www.fapiao-chaxun.top/','https://www.etc-tuikuan.xyz/',
'data:text/html;base64,PGh0bWw+PC9odG1sPg==','javascript:alert(document.cookie)','https://example.com/redirect?url=https://paypa1-login.top/','https://shuadan-fanli.xyz/','https://xn--80ak6aa92e.com/',
'https://p2p-licai-gaoshouyi.top/','https://douyin-dianzan-zhuanqian.xyz/','https://xiaohongshu-kefu.vip/','https://kuaishou-tixian.top/','https://aliyundrive-share.xyz/s/abc',
]

MESSAGE_CASES = [
    # ── 正常消息（OK） ──
    ('【中国银行】您的验证码为 583920，5 分钟内有效，请勿告诉他人。', 'OK'),
    ('【顺丰速运】您的快件 SF1234567890 已签收，感谢使用。', 'OK'),
    ('明天下午三点在三楼会议室开班会，请大家准时参加。', 'OK'),
    ('这周作业：数学练习册 P35-P38，英语背诵 Unit 3。', 'OK'),
    ('妈，我晚上不回来吃饭了，和同学去图书馆。', 'OK'),
    ('学校官网通知：https://www.moe.gov.cn/ 关于寒假安排的通知', 'OK'),
    ('B站这个视频讲得挺好 https://www.bilibili.com/video/BV1xx411c7mD', 'OK'),
    ('京东订单已发货，可以在京东 App 里查物流：https://www.jd.com/', 'OK'),
    ('【12306】您购买的车票已出票，请按时乘车。', 'OK'),
    ('周末一起打球吗？下午四点学校操场。', 'OK'),
    ('老师好，我今天发烧了想请一天假。', 'OK'),
    ('参考资料在这里 https://zh.wikipedia.org/wiki/Python', 'OK'),
    ('【支付宝】您尾号 1234 的账户支出 25.00 元。', 'OK'),
    ('班级群文件已更新，请下载期末复习提纲。', 'OK'),
    ('国家反诈中心提醒：凡是刷单都是诈骗。', 'OK'),
    ('【学信网】您的学籍信息已更新，请登录 https://www.chsi.com.cn/ 查看', 'OK'),
    ('今天食堂有红烧肉，快来！', 'OK'),
    ('GitHub 仓库链接：https://github.com/python/cpython', 'OK'),
    ('【中国移动】您本月话费账单已出，详情请登录中国移动 App 查询。', 'OK'),
    ('运动会报名截止到周五，想参加的同学找体育委员。', 'OK'),
    # ── 诈骗消息（SUS） ──
    ('你好，我是淘宝客服，你购买的商品有质量问题，我们给你双倍赔偿，请加微信并下载会议软件共享屏幕', 'SUS'),
    ('【快递】您的包裹因地址不详派送失败，请点击 http://sf-express-kefu.vip/pay 重新填写地址并补缴运费', 'SUS'),
    ('兼职刷单，日结 200+，先垫付后返利，佣金当场结，加 QQ 详聊', 'SUS'),
    ('这里是XX市公安局，你的银行卡涉嫌洗钱，需要配合调查，把资金转入安全账户，不要告诉家人', 'SUS'),
    ('我是京东金融客服，你大学时开通的校园贷没有注销，会影响你的征信，需要马上处理', 'SUS'),
    ('游戏账号低价出售，私下交易更便宜，加我微信，不走平台', 'SUS'),
    ('恭喜您中奖了！点击链接领取 iPhone：http://zhongjiang-lingjiang.top/get', 'SUS'),
    ('内部消息，老师带单，稳赚不赔，进投资群跟着我操作', 'SUS'),
    ('您的验证码发给我一下，我帮你把账号解封', 'SUS'),
    ('我是你们班主任，我换微信了，这是我新号，帮我先垫付一下资料费，转账给这个账户', 'SUS'),
    ('无抵押低息贷款，秒到账，放款前需要先交保证金和手续费', 'SUS'),
    ('【ETC】您的 ETC 认证失效，请点击 https://etc-renzheng.xyz/ 重新认证，否则将停用', 'SUS'),
    ('原神免费领原石，点击 https://genshin-free-gift.top/login 登录领取', 'SUS'),
    ('你的医保卡被冻结了，点击 http://yibao-jiedong.cc/ 解冻', 'SUS'),
    ('Steam 好友送你游戏：https://steamcommunity.com.trade-offer.top/gift', 'SUS'),
    ('下载这个 App 才能领红包：http://dl.example-hongbao.top/app.apk', 'SUS'),
    ('网恋对象说平台有漏洞，让我充值对冲，提现失败要交解冻金', 'SUS'),
    ('您的支付宝账户异常，请登录 http://alipay-anquan.cn.com/ 进行身份验证', 'SUS'),
    ('退款理赔：您的订单异常，点击 https://tmall-kefu-tuikuan.top/ 办理退款', 'SUS'),
    ('请把银行卡号和验证码告诉我，我帮你办理注销贷款', 'SUS'),
]
MESSAGES = [t for t, _ in MESSAGE_CASES]
