// 用无头 Chrome 打开网页，真实点击检测，检查结果并截图。用法：node ui_check.js <url> <截图目录>
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const url = process.argv[2];
const outDir = process.argv[3] || '/tmp';
const port = 9300 + Math.floor(Math.random() * 500);
const chrome = spawn('google-chrome', ['--headless=new', '--no-sandbox', '--disable-gpu', '--remote-debugging-port=' + port, '--user-data-dir=/tmp/lg-chrome-' + port,
  '--allow-file-access-from-files', '--window-size=390,844', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  let ws, id = 0; const pend = new Map(); const logs = [];
  for (let i = 0; i < 50; i++) { try { const r = await fetch(`http://127.0.0.1:${port}/json/list`); const j = await r.json(); const pg = j.find(x => x.type === 'page'); if (pg) { ws = new WebSocket(pg.webSocketDebuggerUrl); break; } } catch (e) {} await sleep(200); }
  await new Promise(r => ws.addEventListener('open', r));
  ws.addEventListener('message', ev => { const m = JSON.parse(ev.data); if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id); } if (m.method === 'Runtime.exceptionThrown') logs.push('EXC ' + JSON.stringify(m.params.exceptionDetails.exception && m.params.exceptionDetails.exception.description || m.params.exceptionDetails.text)); if (m.method === 'Runtime.consoleAPICalled') logs.push('console.' + m.params.type + ' ' + m.params.args.map(a => a.value || a.description).join(' ')); if (m.method === 'Log.entryAdded') logs.push('log ' + m.params.entry.level + ' ' + m.params.entry.text); });
  const send = (method, params) => new Promise(r => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params: params || {} })); });
  const ev = async expr => { const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); return r.result.result.value; };
  const shot = async name => { const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true }); fs.writeFileSync(path.join(outDir, name), Buffer.from(r.result.data, 'base64')); };
  await send('Runtime.enable'); await send('Log.enable'); await send('Page.enable');
  if (process.env.BLOCK_ENGINE) { await send('Network.enable'); await send('Network.setBlockedURLs', { urls: ['*engine.js*'] }); }
  await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  await send('Page.navigate', { url }); await sleep(1500);
  const res = {};
  res.title = await ev('document.title');
  res.org = await ev('document.getElementById("org-name").textContent');
  res.version = await ev('document.getElementById("version-line").textContent');
  res.warn = await ev('document.getElementById("engine-warn").hidden ? "" : document.getElementById("engine-warn").textContent');
  const cases = [['https://taobao.com.shop-vip.top/login', 'high'], ['这里是市公安局，你的银行卡涉嫌洗钱，需要配合调查，把资金转入安全账户，不要告诉家人', 'high'], ['https://www.12306.cn/', 'safe'], ['明天下午三点开班会', 'unknown']];
  res.checks = [];
  for (const [t, want] of cases) {
    await ev(`document.getElementById('input').value=${JSON.stringify(t)}; document.getElementById('btn-check').click(); 1`);
    await sleep(700);
    const got = await ev(`(function(){var b=document.querySelector('#result .res');return b?b.className.replace('res b-',''):document.getElementById('result').textContent})()`);
    res.checks.push({ t: t.slice(0, 30), want, got, ok: got === want });
    if (want === 'high' && res.checks.length === 2) await shot('ui_result_message.png');
  }
  res.bodyHasAnquanClaim = await ev(`/(链接|网址|网站)?(是)?安全的|绝对安全/.test(document.body.innerText)`);
  await ev("location.hash='#learn'; 1"); await sleep(300);
  res.cards = await ev('document.querySelectorAll(".card").length');
  await ev("document.querySelector('.card').open=true; 1"); await shot('ui_learn.png');
  await ev("location.hash='#quiz'; 1"); await sleep(300);
  await ev("document.querySelectorAll('.opt')[1].click(); 1"); await sleep(200);
  res.quizExplain = await ev('(document.querySelector(".explain")||{}).textContent');
  await shot('ui_quiz.png');
  await ev("location.hash='#check'; document.getElementById('input').value=''; document.getElementById('result').textContent=''; 1"); await shot('ui_home.png');
  res.logs = logs;
  console.log(JSON.stringify(res, null, 1));
  ws.close(); chrome.kill();
  process.exit(res.checks.every(c => c.ok) && !logs.some(l => /EXC|error/.test(l) && !(process.env.BLOCK_ENGINE && /engine\.js|ERR_BLOCKED/.test(l))) ? 0 : 1);
})().catch(e => { console.error(e); chrome.kill(); process.exit(2); });
