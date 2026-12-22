const test = require('node:test'); const assert = require('node:assert'); const fs = require('node:fs'); const path = require('node:path'); const os = require('node:os');
// 實測腳本的判斷函式測試（Mac／Linux 也能跑）：node --test tests/pubtest.test.cjs
// 需要真的安裝檔內容的幾項，只有設了 S（解開的安裝檔所在資料夾）才跑，沒設就略過
process.env.PUB = process.env.PUB || path.join(__dirname, '..');
const L = require(process.env.PUB + '/tests/win-realcheck.cjs');
const S = process.env.S;
test('讀 app.asar 版本（真的 0.2.11 Windows asar）', { skip: !S && '沒有設 S（需要解開的安裝檔）' }, () => {
  const pkg = L.readAsarPackageJson(fs.readFileSync(S + '/verify0211p/win7/resources/app.asar'));
  assert.equal(pkg.version, '0.2.11'); assert.equal(pkg.productName, '分潤小幫手');
});
test('保護開關：0.2.11 過、沒加固的（雲端舊包）抓得到', { skip: !S && '沒有設 S（需要解開的安裝檔）' }, () => {
  assert.equal(L.judgeFuses(L.readFuses(fs.readFileSync(S + '/verify0211p/win7/分潤小幫手.exe'))).ok, true);
  const old = L.judgeFuses(L.readFuses(fs.readFileSync(S + '/b211/win/0.1.0/win-unpacked/分潤小幫手.exe')));
  assert.equal(old.ok, false); assert.equal(old.detail.split('；').length, 4);
});
test('遮蔽：網址、email、使用者名稱', () => {
  const r = L.redact('連 https://abc.example.com/x?y=1 失敗 a.b@c.com C:\\Users\\runneradmin\\AppData');
  assert.ok(!r.includes('example') && !r.includes('@c.com') && !r.includes('runneradmin'), r);
});
test('登入畫面判斷', () => {
  assert.equal(L.judgeLoginTexts([]).ok, false);
  const B = n => ({ t: 'ControlType.Button', n, on: true, off: false }), T = n => ({ t: 'ControlType.Text', n, on: true, off: false });
  assert.equal(L.judgeLoginTexts([T('分潤小幫手（免費封測中）'), B('登入東東官網')]).ok, true);
  assert.equal(L.judgeLoginTexts([T('分潤小幫手（免費封測中）'), B('用東東官網帳號登入')]).ok, false, '按鈕名稱要完全一樣');
  assert.equal(L.judgeLoginTexts([T('分潤小幫手（免費封測中）'), { ...B('登入東東官網'), on: false }]).ok, false, '按不下去不算');
  assert.equal(L.judgeLoginTexts([T('分潤小幫手（免費封測中）'), { ...B('登入東東官網'), off: true }]).ok, false, '不在畫面上不算');
  assert.equal(L.judgeLoginTexts([T('分潤小幫手（免費封測中）'), T('登入沒有完成，請再試一次。')]).ok, false, '只有錯誤訊息裡有登入兩字不算');
  assert.equal(L.judgeLoginTexts([B('登入東東官網')]).ok, false, '沒有程式名稱');
  assert.equal(L.judgeLoginTexts([B('登入東東官網')], false).ok, true);
});
test('latest.yml 換版本號，其他不動', () => {
  const y = 'version: 0.2.11\nfiles:\n  - url: a.exe\n    sha512: X\npath: a.exe\n';
  assert.equal(L.bumpLatestYml(y, '0.2.12'), y.replace('0.2.11', '0.2.12'));
});
test('摘要表格也會遮網址', () => { assert.ok(!L.summarize([{ title: 't', ok: true, detail: 'http://127.0.0.1:8899/' }]).markdown.includes('127.0.0.1')); });
test('公開腳本沒有偵錯開關、沒有官網網址、沒有 token 字樣', () => {
  const src = fs.readFileSync(process.env.PUB + '/tests/win-realcheck.cjs', 'utf8');
  for (const bad of ['--inspect', 'remote-debugging', 'ELECTRON_RUN_AS_NODE', 'NODE_OPTIONS=', 'GH_TOKEN', 'GITHUB_TOKEN']) assert.ok(!src.includes(bad), bad);
  // 網址只准出現本機假更新來源
  const urls = src.match(/https?:\/\/[^\s"'`)]+/g) || [];
  assert.deepEqual(urls.filter(u => !u.startsWith('http://127.0.0.1:')), []);
});

test('latest.yml 逐項核對：對的過、改一個位元組抓得到、版本不對抓得到', { skip: !S && '沒有設 S（需要解開的安裝檔）' }, () => {
  const dir = S + '/ymltest/dl';
  const y = fs.readFileSync(dir + '/latest.yml', 'utf8');
  assert.equal(L.checkLatestYml(y, dir, '0.2.11').ok, true, L.checkLatestYml(y, dir, '0.2.11').detail);
  assert.equal(L.checkLatestYml(y, dir, '0.2.12').ok, false);
  assert.equal(L.checkLatestYml(y.replace(/size: \d+/, 'size: 1'), dir, '0.2.11').ok, false);
  assert.equal(L.checkLatestYml(y.replace(/^sha512: .*$/m, 'sha512: AAAA'), dir, '0.2.11').ok, false);
});
test('workflow：實測工作沒有任何權限；只有拿草稿的工作能讀草稿、而且不執行安裝檔；只能手動觸發', () => {
  const w = fs.readFileSync(process.env.PUB + '/.github/workflows/win-realcheck.yml', 'utf8');
  assert.match(w, /on:\n  workflow_dispatch:/); assert.doesNotMatch(w, /pull_request|push:|schedule:/);
  const real = w.slice(w.indexOf('  realcheck:'));
  assert.match(real, /permissions: \{\}/); assert.doesNotMatch(real, /github\.token|GH_TOKEN|contents: write/);
  const fetch = w.slice(w.indexOf('  fetch:'), w.indexOf('  realcheck:'));
  assert.match(fetch, /runs-on: windows-latest/); assert.doesNotMatch(fetch, /win-realcheck\.cjs" ?\$\{|upgrade|autoupdate|quitpaths/);
  for (const m of w.matchAll(/uses: ([^\s]+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/, '外部動作要釘死版本：' + m[1]);
});

test('第三輪：登入按鈕要種類完全是按鈕、看得到、按得下去；讀不到狀態不算', () => {
  const T = n => ({ t: 'ControlType.Text', n, on: true, off: false });
  const name = T('分潤小幫手（免費封測中）');
  const btn = (o = {}) => ({ t: 'ControlType.Button', n: '登入東東官網', on: true, off: false, ...o });
  assert.equal(L.judgeLoginTexts([name, btn({ off: true }), btn()]).ok, true, '同名隱藏的在前、看得到的在後要過');
  assert.equal(L.judgeLoginTexts([name, { ...btn(), t: 'ControlType.RadioButton' }]).ok, false, 'RadioButton 不算');
  assert.equal(L.judgeLoginTexts([name, { t: 'ControlType.Button', n: '登入東東官網' }]).ok, false, '讀不到狀態不算');
  assert.equal(L.judgeLoginTexts(['分潤小幫手（免費封測中）', '登入東東官網']).ok, false, '只有字串不算');
});
test('第三輪：JSON 裡的 Windows 使用者名稱也遮得掉（含空白、斜線）', () => {
  const j = JSON.stringify({ path: 'C:\\Users\\John Doe\\AppData', b: 'D:/Users/abc/x', e: 'x@y.com', u: 'https://a.b/c' });
  const r = L.redact(j);
  assert.doesNotMatch(r, /John|abc\/x|x@y|https/);
  assert.deepEqual(L.redactDeep({ a: ['C:\\Users\\Bob\\x'], n: 3 }), { a: ['C:\\Users\\[使用者]\\x'], n: 3 });
});
test('第三輪：latest.yml 用 Windows 換行、欄位順序不同也核對得到', { skip: !S && '沒有設 S（需要解開的安裝檔）' }, () => {
  const dir = S + '/ymltest/dl';
  const y = fs.readFileSync(dir + '/latest.yml', 'utf8');
  const { top, files } = L.parseLatestYml(y);
  const f = files[0];
  const crlf = ['version: ' + top.version, 'files:', '  - sha512: ' + f.sha512, '    size: ' + f.size, '    url: ' + f.url, 'path: ' + top.path, 'sha512: ' + top.sha512, "releaseDate: '2026-12-22T00:00:00.000Z'", ''].join('\r\n');
  assert.equal(L.checkLatestYml(crlf, dir, top.version).ok, true, L.checkLatestYml(crlf, dir, top.version).detail);
  assert.equal(L.checkLatestYml(crlf.replace('    size: ' + f.size + '\r\n', ''), dir, top.version).ok, false, '缺 size 要抓到');
});
test('第三輪：實測腳本沒有同步呼叫 PowerShell、結束判定有看結束代碼與安裝程式結束代碼', () => {
  const src = fs.readFileSync(process.env.PUB + '/tests/win-realcheck.cjs', 'utf8');
  const psFn = src.slice(src.indexOf('function ps(name'), src.indexOf('const psJson'));
  assert.match(psFn, /cp\.spawn\('powershell/); assert.doesNotMatch(psFn, /spawnSync/);
  assert.equal((src.match(/spawnSync\('powershell/g) || []).length, 1, '只有語法檢查那一處可以同步跑');
  assert.match(src, /code === 0 && !crashed/);
  assert.match(src, /w\.exit === 0/);
  assert.doesNotMatch(src, /shotWindow\(windowsUnder/);
  assert.match(src, /quitResult\(L, dir, 20000, crashes, before, act\.sent\);\n\s+const w = await watch\.result;/);
});
test('第三輪：workflow 快取鍵用檔案指紋、實測工作再核對一次、舊版也核對', () => {
  const w = fs.readFileSync(process.env.PUB + '/.github/workflows/win-realcheck.yml', 'utf8');
  assert.doesNotMatch(w, /run_attempt/);
  assert.match(w, /key: \$\{\{ needs\.fetch\.outputs\.cache_key \}\}/);
  assert.match(w, /WANT_SHA256: \$\{\{ needs\.fetch\.outputs\.exe_sha256 \}\}/);
  assert.match(w, /verifyfeed old/);
});

test('第四輪：網址後面的參數、權杖也遮掉；截圖不上傳；PowerShell 沒有大小寫撞名的變數', () => {
  const r = L.redact('see https://example.org/a(b)?token=123 and token=abc&x=1 Authorization: Bearer abc.def');
  assert.doesNotMatch(r, /123|token=abc|abc\.def/);
  const w = fs.readFileSync(process.env.PUB + '/.github/workflows/win-realcheck.yml', 'utf8');
  assert.doesNotMatch(w, /\.png/);
  const src = fs.readFileSync(process.env.PUB + '/tests/win-realcheck.cjs', 'utf8');
  assert.match(src, /fs\.rmSync\(f, \{ force: true \}\)/);
  // 每段 PowerShell 裡，不能有只差大小寫的兩個變數（PowerShell 變數不分大小寫）
  const ps = [...src.matchAll(/\$[A-Za-z_][A-Za-z0-9_]*/g)].map(m => m[0]);
  const byLower = {};
  for (const v of ps) (byLower[v.toLowerCase()] = byLower[v.toLowerCase()] || new Set()).add(v);
  const clash = Object.values(byLower).filter(s => s.size > 1).map(s => [...s].join('/'));
  assert.deepEqual(clash.filter(c => !/^\$(1|2)/.test(c)), [], '大小寫撞名：' + clash.join('、'));
});
test('第四輪：捷徑要桌面和開始選單都有', () => {
  const ok = [{ where: '桌面', rel: '分潤小幫手（免費封測中）.lnk', targetExists: true, targetIsApp: true }, { where: '開始選單', rel: '分潤小幫手（免費封測中）\\分潤小幫手（免費封測中）.lnk', targetExists: true, targetIsApp: true }];
  assert.equal(L.judgeShortcuts([ok[0], { ...ok[1], targetIsApp: false }]).ok, false, '指到別的檔不算');
  assert.equal(L.judgeShortcuts(ok).ok, true);
  assert.equal(L.judgeShortcuts([ok[0]]).ok, false);
});

test('第五輪：Bearer、引號包住的欄位都遮得掉；只連帶關確認過身分的程式；下載要真的送完', () => {
  for (const t of ['{"token":"DEMO","password":"TEST"}', 'bearer DEMO', 'auth=Bearer DEMO', "x 'secret': 'DEMO'"]) assert.doesNotMatch(L.redact(t), /DEMO|TEST/, t);
  const src = fs.readFileSync(process.env.PUB + '/tests/win-realcheck.cjs', 'utf8');
  assert.doesNotMatch(src, /'\/T'/);
  assert.match(src, /filter\(x => x\.exact === true\)/);
  assert.match(src, /e\.method === 'GET' && e\.name === n && e\.status === 200 && e\.finished && e\.size > 0 && e\.bytes === e\.size/);
  assert.match(src, /\.finally\(\(\) => setTimeout\(\(\) => process\.exit/);
});

test('第六輪：有空白或逗號的密碼、Bearer 加引號也遮；名字只在選單裡不算；安裝程式要在送出結束之後才開始', () => {
  for (const t of ['{"password":"abc def"}', '{"password":"abc,def"}', 'Bearer "abc"', "pwd='a b,c'"]) assert.doesNotMatch(L.redact(t), /abc|a b/, t);
  const B = { t: 'ControlType.Button', n: '登入東東官網', on: true, off: false };
  assert.equal(L.judgeLoginTexts([{ t: 'ControlType.MenuItem', n: L.NEW_NAME, on: true, off: false }, { t: 'ControlType.Window', n: L.NEW_NAME + ' v0.2.11', on: true, off: false }, B]).ok, false);
  assert.equal(L.judgeLoginTexts([{ t: 'ControlType.Text', n: L.NEW_NAME, on: true, off: false }, B]).ok, true);
  const src = fs.readFileSync(process.env.PUB + '/tests/win-realcheck.cjs', 'utf8');
  assert.match(src, /w\.startMs >= tSent/);
  assert.match(src, /Get-CimInstance Win32_Process/);
  assert.match(src, /const until = Date\.now\(\) \+ 60000/);
  assert.match(src, /busy === false && Date\.now\(\) <= until/);
});

test('第七輪：跳脫引號裡的密碼也遮', () => {
  for (const t of ['{"password":"a\\"b c,d"}', 'Bearer "x\\"y z"']) assert.doesNotMatch(L.redact(t), /b c|y z/, t);
});

test('第八輪：結束計時從真正送出那一刻起算；解除安裝要連主程式檔都刪掉', () => {
  const src = fs.readFileSync(process.env.PUB + '/tests/win-realcheck.cjs', 'utf8');
  assert.equal((src.match(/quitResult\(L, dir, \d+, crashes, before, act\.sent\)/g) || []).length, 3);
  assert.match(src, /!fs\.existsSync\(path\.join\(dir, APP_EXE\)\)/);
});

test('第一次實測後：讀不到捷徑指到哪會講清楚，讀到了才看檔在不在', () => {
  const a = { where: '桌面', rel: L.NEW_NAME + '.lnk', target: '', err: 'wscript: x', targetExists: false, targetIsApp: false };
  const b = { ...a, where: '開始選單' };
  const r = L.judgeShortcuts([a, b]);
  assert.equal(r.ok, false); assert.match(r.problems.join(), /讀不到新名捷徑指到哪/);
  const good = [{ ...a, target: 'C:\\x\\a.exe', targetExists: true, targetIsApp: true }, { ...b, target: 'C:\\x\\a.exe', targetExists: true, targetIsApp: true }];
  assert.equal(L.judgeShortcuts(good).ok, true);
});

test('讀當機傾印：抓得到代碼、模組檔名（不含路徑）、版本、位置；不是傾印回 null', () => {
  const b = Buffer.alloc(600);
  b.write('MDMP', 0, 'latin1'); b.writeUInt32LE(2, 8); b.writeUInt32LE(32, 12);
  b.writeUInt32LE(6, 32); b.writeUInt32LE(168, 36); b.writeUInt32LE(56, 40);
  b.writeUInt32LE(4, 44); b.writeUInt32LE(112, 48); b.writeUInt32LE(224, 52);
  b.writeUInt32LE(0xC0000005, 56 + 8); b.writeBigUInt64LE(0x401234n, 56 + 24);
  b.writeUInt32LE(1, 224); const m = 228;
  b.writeBigUInt64LE(0x400000n, m); b.writeUInt32LE(0x10000, m + 8); b.writeUInt32LE(336, m + 20);
  b.writeUInt32LE((3 << 16) | 4, m + 32); b.writeUInt32LE((0 << 16) | 0, m + 36);
  const name = Buffer.from('C:\\Users\\someone\\AppData\\Local\\Temp\\setup.exe', 'utf16le');
  b.writeUInt32LE(name.length, 336); name.copy(b, 340);
  const r = L.readMinidump(b);
  assert.equal(r.module, 'setup.exe');
  assert.equal(r.code, '0xC0000005');
  assert.equal(r.offset, '0x1234');
  assert.equal(r.version, '3.4.0.0');
  assert.doesNotMatch(r.module, /Users|someone|\\/);
  assert.equal(L.readMinidump(Buffer.from('not a dump')), null);
});
