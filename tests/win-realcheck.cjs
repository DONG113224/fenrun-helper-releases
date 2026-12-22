'use strict';
// tests/win-realcheck.cjs — 分潤小幫手 Windows 真機實測（只在 GitHub 的 Windows 雲端電腦上跑，由 .github/workflows/win-realcheck.yml 手動觸發）。
// 這個倉庫只放安裝檔和測試步驟：這支腳本只用 Node 內建功能，不需要也不讀取程式原始碼。
// 做的事：把安裝檔靜默裝起來 → 開起來 → 只拍程式視窗 → 檢查視窗標題、登入畫面、捷徑、安裝內容、自動更新、各種結束方式。
// 不做的事：不登入、不輸入任何帳號密碼、不連蝦皮、不開瀏覽器、不用任何偵錯介面。只關自己開出來的程式（用程式編號）。
// 用法：node tests/win-realcheck.cjs upgrade | autoupdate | quitpaths | installstab | fresh
// 環境變數：OLD_VERSION、NEW_VERSION、DL_DIR（安裝檔資料夾，預設 dl）、OUT_DIR（截圖與清單，預設 out）、
//           NEW_ASAR_SHA256（新版安裝後 resources/app.asar 應有的 sha256，空白＝不比對）、ROUNDS（自動更新連跑幾次，預設 3）
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');
const crypto = require('node:crypto');
const os = require('node:os');

const NEW_NAME = '分潤小幫手（免費封測中）';
const OLD_NAME = '分潤小幫手';
const MENU_LABEL = NEW_NAME;
const MENU_QUIT_LABEL = '結束分潤小幫手';
const LOGIN_BUTTON = '登入東東官網';
const APP_EXE = OLD_NAME + '.exe';     // 安裝後的主程式檔名
const PKG_NAME = 'fenrun-desktop';     // app.asar 裡 package.json 的 name（用來確認找到的是分潤小幫手、不是別的程式）
const expectedTitle = v => NEW_NAME + ' v' + v;

// ---------- 純函式（Mac 上也能測） ----------
// 讀 app.asar 裡的 package.json（不用任何套件）：檔頭＝4 位元組(4)＋4 位元組(檔頭長度)＋[4 位元組＋4 位元組字串長度＋JSON]
function readAsarPackageJson(buf) {
  const headerSize = buf.readUInt32LE(4);
  const strLen = buf.readUInt32LE(12);
  const header = JSON.parse(buf.slice(16, 16 + strLen).toString('utf8'));
  const e = header.files && header.files['package.json'];
  if (!e || e.offset === undefined) throw new Error('app.asar 裡沒有 package.json');
  const base = 8 + headerSize;
  return JSON.parse(buf.slice(base + Number(e.offset), base + Number(e.offset) + e.size).toString('utf8'));
}
// 讀 Electron 執行檔裡的保護開關（fuses）。標記字串是 Electron 公開的固定值。
const FUSE_SENTINEL = 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX';
const FUSE_NAMES = ['RunAsNode', 'EnableCookieEncryption', 'EnableNodeOptionsEnvironmentVariable', 'EnableNodeCliInspectArguments', 'EnableEmbeddedAsarIntegrityValidation', 'OnlyLoadAppFromAsar', 'LoadBrowserProcessSpecificV8Snapshot', 'GrantFileProtocolExtraPrivileges'];
function readFuses(buf) {
  const at = buf.indexOf(FUSE_SENTINEL);
  if (at < 0) throw new Error('執行檔裡找不到保護開關');
  const p = at + FUSE_SENTINEL.length, len = buf[p + 1], out = {};
  for (let i = 0; i < len; i++) out[FUSE_NAMES[i] || 'fuse' + i] = buf[p + 2 + i] === 0x31;
  return out;
}
const WANT_FUSES = { RunAsNode: false, EnableNodeOptionsEnvironmentVariable: false, EnableNodeCliInspectArguments: false, OnlyLoadAppFromAsar: true };
function judgeFuses(f) {
  const bad = Object.entries(WANT_FUSES).filter(([k, v]) => f[k] !== v).map(([k, v]) => k + (v ? ' 應該開著' : ' 應該關掉'));
  return { ok: bad.length === 0, detail: bad.length ? bad.join('；') : '保護開關都在正確位置（' + Object.keys(WANT_FUSES).map(k => k + '=' + (WANT_FUSES[k] ? '開' : '關')).join('、') + '）' };
}
// 讀小型當機傾印（minidump）：只取出錯代碼、出錯模組「檔名」與版本、模組內位置；不讀其他記憶體內容
function readMinidump(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 32 || buf.toString('latin1', 0, 4) !== 'MDMP') return null;
  const n = buf.readUInt32LE(8), dirRva = buf.readUInt32LE(12);
  let exc = null, mods = [];
  for (let i = 0; i < n; i++) {
    const o = dirRva + i * 12; if (o + 12 > buf.length) break;
    const type = buf.readUInt32LE(o), size = buf.readUInt32LE(o + 4), rva = buf.readUInt32LE(o + 8);
    if (rva + size > buf.length) continue;
    if (type === 6 && size >= 168) exc = { code: buf.readUInt32LE(rva + 8), addr: Number(buf.readBigUInt64LE(rva + 24)) };
    if (type === 4 && size >= 4) {
      const cnt = buf.readUInt32LE(rva);
      for (let k = 0; k < cnt; k++) {
        const m = rva + 4 + k * 108; if (m + 108 > buf.length) break;
        const base = Number(buf.readBigUInt64LE(m)), sz = buf.readUInt32LE(m + 8), nameRva = buf.readUInt32LE(m + 20);
        const ms = buf.readUInt32LE(m + 24 + 8), ls = buf.readUInt32LE(m + 24 + 12);
        let name = '';
        if (nameRva + 4 <= buf.length) { const len = buf.readUInt32LE(nameRva); if (nameRva + 4 + len <= buf.length) name = buf.toString('utf16le', nameRva + 4, nameRva + 4 + len); }
        mods.push({ base, size: sz, name: path.win32.basename(name), version: [ms >>> 16, ms & 0xffff, ls >>> 16, ls & 0xffff].join('.') });
      }
    }
  }
  if (!exc) return null;
  const hit = mods.find(m => exc.addr >= m.base && exc.addr < m.base + m.size);
  return { code: '0x' + exc.code.toString(16).toUpperCase().padStart(8, '0'), module: hit ? hit.name : '（不在任何模組裡）', version: hit ? hit.version : '', offset: hit ? '0x' + (exc.addr - hit.base).toString(16).toUpperCase() : '' };
}
function judgeTitle(titles, version) {
  const want = expectedTitle(version);
  const seen = (titles || []).filter(Boolean);
  return { ok: seen.includes(want), expected: want, seen };
}
function judgeShortcuts(list) {
  const base = rel => path.win32.basename(String(rel)).replace(/\.lnk$/i, '');
  const items = list || [];
  const news = items.filter(i => base(i.rel) === NEW_NAME);
  const stale = items.filter(i => base(i.rel) === OLD_NAME);
  const problems = [];
  if (!news.length) problems.push('找不到新名「' + NEW_NAME + '」的捷徑');
  for (const w of ['桌面', '開始選單']) if (news.length && !news.some(i => i.where === w)) problems.push(w + '沒有新名捷徑');
  for (const s of stale) problems.push('舊名捷徑殘留：' + s.where + '／' + base(s.rel) + '.lnk');
  for (const n of news) {
    if (n.target === '') problems.push('讀不到新名捷徑指到哪：' + n.where + '／' + base(n.rel) + '.lnk' + (n.err ? '（' + redact(String(n.err)).slice(0, 120) + '）' : ''));
    else if (n.agree === false) problems.push('兩種讀法讀到的捷徑目標不一樣：' + n.where + '／' + base(n.rel) + '.lnk');
    else if (!n.targetExists) problems.push('新名捷徑指到不存在的檔：' + n.where + '／' + base(n.rel) + '.lnk');
  }
  for (const n of news) if (n.targetExists && n.targetIsApp !== true) problems.push('新名捷徑指的不是這次安裝的主程式：' + n.where + '／' + base(n.rel) + '.lnk');
  return { ok: problems.length === 0, problems };
}
// 登入畫面：從視窗的無障礙資訊讀到的元件（跟螢幕閱讀器讀到的一樣）：[{ t: 種類, n: 名稱, on: 能不能按, off: 在不在畫面外 }]。只回報有沒有，不印內容。
// 要有一個種類剛好是「按鈕」、名稱剛好是「登入東東官網」、而且看得到又按得下去的元件；讀不到狀態一律當不合格。
function judgeLoginTexts(items, needName = true) {
  const list = (items || []).filter(i => i && typeof i === 'object').map(i => ({ t: String(i.t || ''), n: String(i.n || ''), on: i.on, off: i.off }));
  const all = list.map(i => i.n).join('\n');
  if (!all.trim()) return { ok: false, detail: '讀不到畫面文字' };
  const problems = [];
  const named = list.filter(i => i.t === 'ControlType.Button' && i.n === LOGIN_BUTTON);
  if (!named.length) problems.push('畫面上沒有「' + LOGIN_BUTTON + '」按鈕');
  else if (!named.some(i => i.on === true && i.off === false)) problems.push('「' + LOGIN_BUTTON + '」按鈕看不到或按不下去');
  // 名字要出現在登入畫面本身（視窗標題、網頁標題、選單裡的不算）
  const NOT_PAGE = ['ControlType.Window', 'ControlType.Document', 'ControlType.Pane', 'ControlType.TitleBar', 'ControlType.MenuBar', 'ControlType.Menu', 'ControlType.MenuItem'];
  if (needName && !list.some(i => i.n === NEW_NAME && i.off === false && i.t && !NOT_PAGE.includes(i.t))) problems.push('登入畫面上沒有「' + NEW_NAME + '」');
  return { ok: problems.length === 0, detail: problems.length ? problems.join('；') : '登入畫面有出現（「' + LOGIN_BUTTON + '」按鈕看得到、按得下去）' + (needName ? '，名字帶「（免費封測中）」' : '') };
}
function judgeUserData({ dirs, markerKept }) {
  const list = dirs || [];
  const problems = [];
  if (!list.includes(OLD_NAME)) problems.push('找不到原本的使用者資料夾「' + OLD_NAME + '」');
  if (list.includes(NEW_NAME)) problems.push('冒出帶後綴的新資料夾「' + NEW_NAME + '」（登入狀態會不見）');
  if (!markerKept) problems.push('升級前放的記號檔不見了');
  return { ok: problems.length === 0, detail: problems.length ? problems.join('；') : '原本的資料夾「' + OLD_NAME + '」和記號檔都還在、沒有新名資料夾' };
}
// 日誌、記錄都是公開的：網址、email、Windows 使用者名稱一律遮掉
// 路徑分隔可能是 \、/，或寫進 JSON 後變成兩個反斜線；使用者名稱可能有空白
function redact(s) {
  let t = String(s == null ? '' : s)
    .replace(/https?:\/\/[^\s"'<>]+/gi, '[網址]')
    // 先遮授權內容本身（Bearer／Basic 後面那串，可能有引號），再遮「欄位名＝值」：值有引號就整段遮到對應的引號（裡面有空白、逗號也一樣）
    .replace(/\b(bearer|basic)\s+("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s"',;}]+)/gi, '$1 [遮]')
    .replace(/(["']?)\b(token|access_token|refresh_token|id_token|code|key|api_key|apikey|secret|client_secret|password|passwd|pwd|sig|signature|auth|authorization|session|cookie)\1(\s*[=:]\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s&,;}"']*)/gi,
      (m, q1, k, sep, v) => q1 + k + q1 + sep + (/^(bearer|basic)$/i.test(v) ? v : v.startsWith('"') ? '"[遮]"' : v.startsWith("'") ? "'[遮]'" : '[遮]'))
    .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '[email]')
    .replace(/([A-Za-z]:(?:\\\\|\\|\/)+Users(?:\\\\|\\|\/)+)[^\\\/"'\r\n<>|]+/gi, '$1[使用者]');
  const u = process.env.USERNAME;
  if (u && u.length >= 3) t = t.split(u).join('[使用者]');
  return t;
}
// 物件先逐欄遮，再轉成 JSON
function redactDeep(v) {
  if (typeof v === 'string') return redact(v);
  if (Array.isArray(v)) return v.map(redactDeep);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactDeep(x)]));
  return v;
}
function summarize(checks) {
  const list = checks || [];
  const allOk = list.length > 0 && list.every(c => c.ok);
  const lines = ['| 結果 | 項目 | 說明 |', '|---|---|---|'];
  for (const c of list) lines.push('| ' + (c.ok ? '✅' : '❌') + ' | ' + c.title + ' | ' + redact(c.detail).replace(/\|/g, '／').replace(/\n/g, ' ') + ' |');
  return { allOk, markdown: (allOk ? '## 全部通過\n\n' : '## 有項目沒過\n\n') + lines.join('\n') + '\n' };
}
// 本機更新來源用的 latest.yml：把版本號換掉（測「已經是 0.2.11 的程式再遇到下一版」時用；檔案與 sha512 不動）
function bumpLatestYml(text, version) {
  return String(text).replace(/^version: .*$/m, 'version: ' + version);
}
// 草稿裡的 latest.yml 逐項核對：版本、每個檔案的大小與 sha512、最上層 path／sha512（Windows 換行、欄位順序不同都讀得懂）
function parseLatestYml(text) {
  const t = String(text).replace(/\r\n?/g, '\n');
  const unq = v => String(v).trim().replace(/^(['"])(.*)\1$/, '$2');
  const top = {}, files = [];
  let inFiles = false, cur = null;
  for (const line of t.split('\n')) {
    let m;
    if (/^files:\s*$/.test(line)) { inFiles = true; continue; }
    if (inFiles && (m = /^\s+-\s+(\w+):\s*(.*)$/.exec(line))) { cur = { [m[1]]: unq(m[2]) }; files.push(cur); continue; }
    if (inFiles && cur && (m = /^\s+(\w+):\s*(.*)$/.exec(line))) { cur[m[1]] = unq(m[2]); continue; }
    if ((m = /^(\w+):\s*(.*)$/.exec(line))) { inFiles = false; cur = null; top[m[1]] = unq(m[2]); }
  }
  return { top, files };
}
function checkLatestYml(text, dir, version) {
  const { top, files } = parseLatestYml(text), problems = [];
  if (top.version !== version) problems.push('版本是 ' + top.version + '，應該是 ' + version);
  if (!files.length) problems.push('沒有列出任何檔案');
  const sha = f => crypto.createHash('sha512').update(fs.readFileSync(f)).digest('base64');
  files.forEach((f, i) => {
    const miss = ['url', 'sha512', 'size'].filter(k => !f[k]);
    if (miss.length) { problems.push('檔案清單第 ' + (i + 1) + ' 項缺 ' + miss.join('、')); return; }
    const p = path.join(dir, path.basename(f.url));
    if (path.basename(f.url) !== f.url) { problems.push(f.url + ' 不是單純檔名'); return; }
    if (!fs.existsSync(p)) { problems.push('少了 ' + f.url); return; }
    if (fs.statSync(p).size !== Number(f.size)) problems.push(f.url + ' 大小不對');
    if (sha(p) !== f.sha512) problems.push(f.url + ' sha512 不對');
  });
  if (!top.path || !files.some(f => f.url === top.path)) problems.push('最上層 path 不在檔案清單裡');
  else if (files.find(f => f.url === top.path).sha512 !== top.sha512) problems.push('最上層 sha512 跟檔案清單不一致');
  return { ok: problems.length === 0, detail: problems.length ? problems.join('；') : 'latest.yml 版本 ' + top.version + '、' + files.length + ' 個檔案的大小與 sha512 都對得上' };
}
module.exports = { readMinidump, checkLatestYml, parseLatestYml, redactDeep, readAsarPackageJson, readFuses, judgeFuses, judgeTitle, judgeShortcuts, judgeLoginTexts, judgeUserData, redact, summarize, bumpLatestYml, expectedTitle, NEW_NAME, OLD_NAME, FUSE_SENTINEL };
if (require.main !== module) return;
if (process.argv[2] === 'verifyfeed') {
  const r = checkLatestYml(fs.readFileSync(path.join(process.argv[3], 'latest.yml'), 'utf8'), process.argv[3], process.argv[4]);
  console.log(redact((r.ok ? '✅ ' : '❌ ') + r.detail));
  process.exit(r.ok ? 0 : 1);
}


// ---------- 以下只在 Windows 雲端電腦上跑 ----------
const OLD_VERSION = process.env.OLD_VERSION || '0.2.10';
const NEW_VERSION = process.env.NEW_VERSION || '0.2.11';
const DL_DIR = path.resolve(process.env.DL_DIR || 'dl');
const OUT_DIR = path.resolve(process.env.OUT_DIR || 'out');
const NEW_ASAR_SHA256 = String(process.env.NEW_ASAR_SHA256 || '').trim().toLowerCase();
const APPDATA = process.env.APPDATA || '';
const LOCALAPPDATA = process.env.LOCALAPPDATA || '';
const sleep = ms => new Promise(r => setTimeout(r, ms));

fs.mkdirSync(OUT_DIR, { recursive: true });
function log(...a) {
  const line = new Date().toISOString().slice(11, 19) + ' ' + redact(a.join(' '));
  console.log(line);
  try { fs.appendFileSync(path.join(OUT_DIR, 'log.txt'), line + '\n'); } catch { /* 寫不進不影響 */ }
}

// PowerShell：腳本只放英文，中文一律走環境變數（避免編碼問題）。
// 出錯一律結束代碼 3（Node 會當成「查詢失敗」，不會跟「查到 0 個」混在一起）。
const PS_HEAD = [
  "$ErrorActionPreference='Stop'",
  "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
  "trap { [Console]::Error.WriteLine([string]$_); exit 3 }",
  "function PPath($p){ try { return [string]$p.Path } catch { return '' } }",
  "function NowMs(){ return [DateTimeOffset]::Now.ToUnixTimeMilliseconds() }",
  '',
].join('\n');
const WIN32 = [
  'Add-Type @"',
  'using System; using System.Runtime.InteropServices;',
  'public class FrW {',
  '  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }',
  '  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);',
  '  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);',
  '  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();',
  '  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);',
  '  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);',
  '  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();',
  '  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);',
  '  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);',
  '  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte sc, uint f, UIntPtr e);',
  '}',
  '"@',
  // 把視窗拉到最前面：先直接拉；拉不動再用「按一下 Alt」的老辦法（Windows 才准切前景），然後按 Esc 收掉可能被 Alt 叫出的選單
  'function FgPid(){ $fp=[uint32]0; [void][FrW]::GetWindowThreadProcessId([FrW]::GetForegroundWindow(),[ref]$fp); return [int]$fp }',
  'function Key($vk){ [FrW]::keybd_event($vk,0,0,[UIntPtr]::Zero); [FrW]::keybd_event($vk,0,2,[UIntPtr]::Zero) }',
  'function Front($h){',
  '  [void][FrW]::ShowWindow($h,9); [void][FrW]::SetForegroundWindow($h); Start-Sleep -Milliseconds 500',
  '  if([FrW]::GetForegroundWindow() -eq $h){ return $true }',
  '  Key 0x12; [void][FrW]::SetForegroundWindow($h); Start-Sleep -Milliseconds 500; Key 0x1B; Start-Sleep -Milliseconds 300',
  '  return ([FrW]::GetForegroundWindow() -eq $h) }',
  '',
].join('\n');
const UIA = [
  'Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes',
  '$A=[System.Windows.Automation.AutomationElement]',
  '$TS=[System.Windows.Automation.TreeScope]',
  '$CT=[System.Windows.Automation.ControlType]',
  'function PC($prop,$val){ return New-Object System.Windows.Automation.PropertyCondition($prop,$val) }',
  // 在同一個程式（程式編號）的視窗裡找名稱完全一樣、看得到、按得下去的元件
  'function FindIn($scope,$name,$type){',
  '  $c=@((PC $A::NameProperty $name),(PC $A::ProcessIdProperty ([int]$env:APP_PID)))',
  '  if($type){ $c+=(PC $A::ControlTypeProperty $type) }',
  '  $all=$scope.FindAll($TS::Descendants,(New-Object System.Windows.Automation.AndCondition -ArgumentList (,[System.Windows.Automation.Condition[]]$c)))',
  '  foreach($e in $all){ if($e.Current.IsEnabled -and -not $e.Current.IsOffscreen){ return $e } }',
  '  return $null }',
  // 選單打開後是另一個最上層小視窗：只在這個程式自己的最上層視窗裡找
  'function FindQuit(){',
  '  $tops=$A::RootElement.FindAll($TS::Children,(PC $A::ProcessIdProperty ([int]$env:APP_PID)))',
  '  foreach($t in $tops){ $q=FindIn $t $env:MENU_QUIT $CT::MenuItem; if($q){ return $q } }',
  '  return $null }',
  'function TryInvoke($e){ try { $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); return $true } catch { return $false } }',
  'function TryExpand($e){ try { $e.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand(); return $true } catch { return $false } }',
  '',
].join('\n');
const PS = {
  windows: PS_HEAD + "$o=@(Get-Process | Where-Object { try { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle } catch { $false } } | ForEach-Object { [pscustomobject]@{ pid=$_.Id; hwnd=[int64]$_.MainWindowHandle; title=$_.MainWindowTitle; path=(PPath $_) } })\n[Console]::Out.Write((ConvertTo-Json -InputObject $o -Compress))\n",
  // 分潤小幫手自己的程式（主程式和它的子程式都是同一個執行檔）；讀不到路徑、但名稱是主程式的也算（寧可當作還在跑）。
  // 解除安裝程式、安裝程式不算在內，所以更新時不會被誤關
  procs: PS_HEAD + [
    "$exe=Join-Path $env:APP_DIR $env:APP_EXE",
    "$o=@(Get-Process | ForEach-Object { try { $p=PPath $_; $hit=$false",
    "  if($p){ $hit=[string]::Equals($p,$exe,[StringComparison]::OrdinalIgnoreCase) } elseif($_.ProcessName -eq $env:APP_NAME){ $hit=$true }",
    "  if($hit){ [pscustomobject]@{ pid=$_.Id; name=$_.ProcessName; exact=[bool]$p } } } catch {} })",
    "[Console]::Out.Write((ConvertTo-Json -InputObject $o -Compress))",
  ].join('\n') + '\n',
  // 這次安裝相關、還在跑的程式：
  // ① 安裝程式和它一路開出來的子孫程式（照「是誰開的」往下找；之前看過的編號也一直算，中間那層先結束也追得到）
  // ② 安裝程式開始之後才出現、從更新暫存／安裝資料夾／暫存資料夾跑起來的程式（萬一中間那層在被看到之前就結束）
  // 分潤小幫手主程式本身不算（它不是安裝程式）
  installers: PS_HEAD + [
    "$known=@{}; foreach($x in ([string]$env:KNOWN -split ',')){ if($x){ $known[[int]$x]=1 } }; $known[[int]$env:ROOT_PID]=1",
    "$since=[DateTimeOffset]::FromUnixTimeMilliseconds([int64]$env:SINCE_MS).LocalDateTime",
    "$dirs=@(@($env:PENDING_DIR,$env:APP_DIR,[IO.Path]::GetTempPath()) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\\')+'\\' })",
    "$appExe=Join-Path $env:APP_DIR $env:APP_EXE",
    "$all=@(Get-CimInstance Win32_Process | ForEach-Object { [pscustomobject]@{ id=[int]$_.ProcessId; parent=[int]$_.ParentProcessId; name=[string]$_.Name; path=[string]$_.ExecutablePath; created=$_.CreationDate } })",
    "do { $added=$false; foreach($p in $all){ if($known.ContainsKey($p.parent) -and -not $known.ContainsKey($p.id) -and $p.id -ne $p.parent){ $known[$p.id]=1; $added=$true } } } while($added)",
    "$alive=@($all | Where-Object { $q=$_; if($q.path -and [string]::Equals($q.path,$appExe,[StringComparison]::OrdinalIgnoreCase)){ return $false }",
    "  if($known.ContainsKey($q.id)){ return $true }",
    "  if($q.created -and $q.created -ge $since -and $q.path){ foreach($d in $dirs){ if($q.path.StartsWith($d,[StringComparison]::OrdinalIgnoreCase)){ return $true } } }",
    "  return $false } | ForEach-Object { [pscustomobject]@{ pid=$_.id; name=$_.name } })",
    "[Console]::Out.Write((ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ alive=$alive; known=@($known.Keys) })))",
  ].join('\n') + '\n',
  // 在送出結束之前就開始盯：安裝程式一出現就抓住，等它跑完，回報結束代碼
  watchInstaller: PS_HEAD + [
    "Set-Content -LiteralPath $env:READY_FILE -Value 'ready'",
    "$end=(Get-Date).AddSeconds([int]$env:WATCH_SEC); $f=$null",
    "$pend=$env:PENDING_DIR.TrimEnd('\\')+'\\'",
    // 只認從更新暫存資料夾跑起來的安裝程式（electron-updater 下載後放在那裡）
    "while((Get-Date) -lt $end -and -not $f){ $f=@(Get-Process | Where-Object { try { $_.ProcessName -like 'fenrun-helper-setup*' -and (PPath $_).StartsWith($pend,[StringComparison]::OrdinalIgnoreCase) } catch { $false } })[0]; if(-not $f){ Start-Sleep -Milliseconds 200 } }",
    "if(-not $f){ [Console]::Out.Write('{\"seen\":false}'); exit 0 }",
    "$h=$null; try { $h=$f.Handle } catch {}",
    "$t0=Get-Date; $done=$f.WaitForExit([int]$env:WAIT_MS); $code=$null",
    "if($done -and $h){ try { $code=$f.ExitCode } catch {} }",
    "$st=0; try { $st=([DateTimeOffset]$f.StartTime).ToUnixTimeMilliseconds() } catch {}",
    "[Console]::Out.Write((ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ seen=$true; pid=$f.Id; startMs=$st; finished=[bool]$done; exit=$code; secs=[math]::Round(((Get-Date)-$t0).TotalSeconds,1) })))",
  ].join('\n') + '\n',
  // 捷徑：兩種讀法都跑、各自記結果（成功／空白／出錯的種類和代碼），存在與否交給 Node 判斷
  shortcuts: PS_HEAD + [
    "$sh=$null; $app=$null",
    "try { $sh=New-Object -ComObject WScript.Shell } catch { $sh=$null }",
    "try { $app=New-Object -ComObject Shell.Application } catch { $app=$null }",
    "function ErrTag($e){ try { return 'error:'+$e.Exception.GetType().Name+':'+('{0:X8}' -f $e.Exception.HResult) } catch { return 'error' } }",
    "$roots=@(@{w='desktop';d=[Environment]::GetFolderPath('Desktop')},@{w='desktop';d=[Environment]::GetFolderPath('CommonDesktopDirectory')},@{w='startmenu';d=[Environment]::GetFolderPath('Programs')},@{w='startmenu';d=[Environment]::GetFolderPath('CommonPrograms')})",
    "$out=@()",
    "foreach($r in $roots){",
    "  if(-not $r.d -or -not (Test-Path -LiteralPath $r.d)){continue}",
    // 公用資料夾裡有些子資料夾本來就讀不到：這類錯誤只記在錯誤輸出，不中斷
    "  Get-ChildItem -LiteralPath $r.d -Recurse -Filter *.lnk -File -ErrorAction SilentlyContinue -ErrorVariable ge | ForEach-Object {",
    "    $f=$_",
    "    $ws=''; $wsState='nocom'",
    "    if($sh){ try { $l=$sh.CreateShortcut($f.FullName); $ws=[string]$l.TargetPath; if($ws){$wsState='ok'}else{$wsState='empty'} } catch { $wsState=ErrTag $_ } }",
    "    $sp=''; $spState='nocom'",
    "    if($app){ try { $sp=[string]$app.Namespace($f.DirectoryName).ParseName($f.Name).GetLink.Path; if($sp){$spState='ok'}else{$spState='empty'} } catch { $spState=ErrTag $_ } }",
    "    $dirPfx=$env:APP_DIR.TrimEnd('\\')+'\\'",
    "    $hit=$f.Name.Contains($env:LNK_MATCH) -or ($ws -and $ws.StartsWith($dirPfx,[StringComparison]::OrdinalIgnoreCase)) -or ($sp -and $sp.StartsWith($dirPfx,[StringComparison]::OrdinalIgnoreCase))",
    "    if($hit){ $out+=[pscustomobject]@{ where=$r.w; rel=$f.FullName.Substring($r.d.Length).TrimStart('\\'); full=$f.FullName; ws=$ws; wsState=$wsState; sp=$sp; spState=$spState } }",
    "  }",
    "  if($ge){ [Console]::Error.WriteLine('skip ' + @($ge).Count + ' unreadable folders') }",
    "}",
    "[Console]::Out.Write((ConvertTo-Json -InputObject @($out) -Compress))",
  ].join('\n') + '\n',
  // 最近幾分鐘「程式當掉」的系統紀錄（事件 1000）：只取程式名、出錯的模組名、錯誤代碼，不取路徑
  // 雲端機環境（記錄用）：防毒即時掃描開著沒、防毒程式到目前用了多少 CPU 秒數、系統當機紀錄有沒有被關掉
  avstatus: PS_HEAD + [
    "$o=[ordered]@{}",
    "try { $m=Get-MpComputerStatus -ErrorAction Stop; $o.rtp=[bool]$m.RealTimeProtectionEnabled; $o.av=[bool]$m.AntivirusEnabled } catch { $o.rtp=$null; $o.av=$null }",
    "try { $o.mpCpu=[double](Get-Process MsMpEng -ErrorAction Stop).CPU } catch { $o.mpCpu=$null }",
    "try { $w=Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting' -ErrorAction Stop; $o.werDisabled=[int]$w.Disabled } catch { $o.werDisabled=$null }",
    "$o.os=[Environment]::OSVersion.Version.ToString()",
    "[Console]::Out.Write((ConvertTo-Json -Compress -InputObject ([pscustomobject]$o)))",
  ].join('\n') + '\n',
  // 安裝程式當掉時留下「當機傾印」（只存在雲端機的暫存資料夾、不上傳；只讀出模組名、版本、位置）
  // 這台雲端機用完就丟：打開系統的當機回報、指定兩個安裝檔名當掉時存小型傾印
  dumpsetup: PS_HEAD + [
    "$base='HKLM:\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting'",
    "try {",
    "  $was=$null; try { $was=(Get-ItemProperty -LiteralPath $base -ErrorAction Stop).Disabled } catch {}",
    "  foreach($root in @($base,'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\Windows Error Reporting')){",
    "    foreach($n in @($env:N1,$env:N2)){ if(-not $n){continue}; $k=$root+'\\LocalDumps\\'+$n",
    "      New-Item -Path $k -Force | Out-Null",
    "      New-ItemProperty -Path $k -Name DumpFolder -Value $env:DUMP_DIR -PropertyType ExpandString -Force | Out-Null",
    "      New-ItemProperty -Path $k -Name DumpType -Value 1 -PropertyType DWord -Force | Out-Null",
    "      New-ItemProperty -Path $k -Name DumpCount -Value 30 -PropertyType DWord -Force | Out-Null } }",
    "  if(-not (Test-Path -LiteralPath $base)){ New-Item -Path $base -Force | Out-Null }",
    "  Set-ItemProperty -LiteralPath $base -Name Disabled -Value 0 -Type DWord",
    "  Set-ItemProperty -LiteralPath $base -Name DontShowUI -Value 1 -Type DWord",
    "  $svc='?'; try { Set-Service -Name WerSvc -StartupType Manual -ErrorAction Stop; Start-Service -Name WerSvc -ErrorAction Stop; $svc=(Get-Service WerSvc).Status.ToString() } catch { $svc='start-fail' }",
    "  [Console]::Out.Write('ok|was='+[string]$was+'|svc='+$svc)",
    "} catch { [Console]::Out.Write('fail:'+$_.Exception.GetType().Name) }",
  ].join('\n') + '\n',
  // 只找「這次這個安裝程式」的當機紀錄（Application Error／事件 1000、程式名＝安裝檔名、時間在這次之後）
  // 輸出：query＝ok／fail、matched＝符合的（只有模組名、錯誤代碼、位置）、others＝同時段其他程式當機的「數量」
  crashinfo: PS_HEAD + [
    "$since=[DateTimeOffset]::FromUnixTimeMilliseconds([int64]$env:SINCE_MS).LocalDateTime",
    "$q='ok'; $ev=@()",
    "try { $ev=@(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Error'; Id=1000; StartTime=$since} -ErrorAction Stop) } catch { if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){ $ev=@() } else { $q='fail' } }",
    "$m=@(); $others=0",
    "foreach($e in $ev){ $d=@{}; try { foreach($x in ([xml]$e.ToXml()).Event.EventData.Data){ $d[[string]$x.Name]=[string]$x.'#text' } } catch {}",
    "  if([string]::Equals($d['AppName'],$env:INST_NAME,[StringComparison]::OrdinalIgnoreCase)){ $m+=[pscustomobject]@{ module=$d['ModuleName']; code=$d['ExceptionCode']; offset=$d['FaultingOffset'] } } else { $others++ } }",
    "[Console]::Out.Write((ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ query=$q; matched=@($m); others=$others })))",
  ].join('\n') + '\n',
  // 系統層的記憶體防護設定（ASLR／DEP／SEHOP）：舊安裝程式外殼（NSIS 3.04，2018 年）可能跟某些設定不合
  mitig: PS_HEAD + [
    "$o=[ordered]@{}",
    "try { $m=Get-ProcessMitigation -System -ErrorAction Stop; $o.forceRelocate=[string]$m.Aslr.ForceRelocateImages; $o.bottomUp=[string]$m.Aslr.BottomUp; $o.highEntropy=[string]$m.Aslr.HighEntropy; $o.dep=[string]$m.Dep.Enable; $o.sehop=[string]$m.SEHOP.Enable } catch { $o.err=$_.Exception.GetType().Name }",
    "[Console]::Out.Write((ConvertTo-Json -Compress -InputObject ([pscustomobject]$o)))",
  ].join('\n') + '\n',
  // 系統當機回報（WER）資料夾裡，這次之後新出現、跟安裝程式有關的報告：只讀「出錯模組、版本、代碼、位置」這幾欄
  werreports: PS_HEAD + [
    "$since=[DateTimeOffset]::FromUnixTimeMilliseconds([int64]$env:SINCE_MS).LocalDateTime",
    "$roots=@((Join-Path $env:ProgramData 'Microsoft\\Windows\\WER\\ReportArchive'),(Join-Path $env:ProgramData 'Microsoft\\Windows\\WER\\ReportQueue'),(Join-Path $env:LOCALAPPDATA 'Microsoft\\Windows\\WER\\ReportArchive'),(Join-Path $env:LOCALAPPDATA 'Microsoft\\Windows\\WER\\ReportQueue'))",
    "$out=@(); $others=0",
    "foreach($r in $roots){ if(-not (Test-Path -LiteralPath $r)){continue}",
    "  foreach($d in @(Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since })){",
    "    $f=Join-Path $d.FullName 'Report.wer'; if(-not (Test-Path -LiteralPath $f)){continue}",
    "    $lines=@(Get-Content -LiteralPath $f -Encoding Unicode -ErrorAction SilentlyContinue); $names=@{}; $vals=@{}; $app=''",
    "    foreach($l in $lines){ if($l -match '^Sig\\[(\\d+)\\]\\.Name=(.*)$'){ $names[$matches[1]]=$matches[2] } elseif($l -match '^Sig\\[(\\d+)\\]\\.Value=(.*)$'){ $vals[$matches[1]]=$matches[2] } elseif($l -match '^AppName=(.*)$'){ $app=$matches[1] } }",
    "    $sig=[ordered]@{}; foreach($k in $names.Keys){ $n=$names[$k]; if($n -match 'Application Name|Fault Module Name|Fault Module Version|Exception Code|Exception Offset'){ $sig[$n]=$vals[$k] } }",
    "    $an=[string]$sig['Application Name']",
    "    if(($an -like 'fenrun*') -or ($an -like 'Un_*') -or ($an -like 'Au_*') -or ($an -like 'Uninstall*') -or ($app -like '*fenrun*')){ $out+=[pscustomobject]@{ kind=($d.Name -split '_')[0]; sig=[pscustomobject]$sig } } else { $others++ } } }",
    "[Console]::Out.Write((ConvertTo-Json -Compress -Depth 4 -InputObject ([pscustomobject]@{ reports=@($out); others=$others })))",
  ].join('\n') + '\n',
  // 用 Start-Process 跑安裝程式（跟在檔案總管點兩下一樣走系統的「開啟」流程，不經過 Node 的管線）
  shellrun: PS_HEAD + "$p=Start-Process -FilePath $env:EXE -ArgumentList '/S' -Wait -PassThru\n[Console]::Out.Write([string]$p.ExitCode)\n",
  // 只拍程式視窗：用 PrintWindow 拍視窗本身（不從螢幕截，免得拍到別的東西）；拍出來一片同色會在日誌註明
  shotWindow: PS_HEAD + "Add-Type -AssemblyName System.Drawing\n" + WIN32 + [
    "[void][FrW]::SetProcessDPIAware()",
    "$h=[IntPtr][int64]$env:HWND",
    "$r=New-Object FrW+RECT; [void][FrW]::GetWindowRect($h,[ref]$r)",
    "$w=$r.R-$r.L; $hh=$r.B-$r.T",
    "if($w -le 0 -or $hh -le 0){ [Console]::Out.Write('norect'); exit 0 }",
    "$bmp=New-Object System.Drawing.Bitmap $w,$hh",
    "$g=[System.Drawing.Graphics]::FromImage($bmp); $dc=$g.GetHdc(); [void][FrW]::PrintWindow($h,$dc,2); $g.ReleaseHdc($dc); $g.Dispose()",
    "$seen=@{}; for($i=1;$i -lt 12;$i++){ for($j=1;$j -lt 12;$j++){ $seen[$bmp.GetPixel([int]($w*$i/12),[int]($hh*$j/12)).ToArgb()]=1 } }",
    "$how='printwindow'",
    "if($seen.Count -le 1){ $how='printwindow-blank' }",
    "$bmp.Save($env:SHOT,[System.Drawing.Imaging.ImageFormat]::Png)",
    "[Console]::Out.Write($how+' '+$w+'x'+$hh+' colors='+$seen.Count)",
  ].join('\n') + '\n',
  // 視窗裡的元件（無障礙資訊；跟螢幕閱讀器讀到的一樣）。第一次問 Chromium 才會開始提供，所以多讀幾次，
  // 直到看到「名稱完全一樣、看得到、按得下去」的按鈕（剛載入時按鈕可能還不能按）
  texts: PS_HEAD + UIA + [
    "$h=[IntPtr][int64]$env:HWND",
    "$names=@()",
    "for($k=0;$k -lt 15;$k++){",
    "  try { $root=$A::FromHandle($h)",
    "    $all=$root.FindAll($TS::Descendants,[System.Windows.Automation.Condition]::TrueCondition)",
    "    $names=@(); foreach($e in $all){ $n=$e.Current.Name; if($n){ $names+=[pscustomobject]@{ t=[string]$e.Current.ControlType.ProgrammaticName; n=$n; on=[bool]$e.Current.IsEnabled; off=[bool]$e.Current.IsOffscreen } } } } catch { $names=@() }",
    "  if(@($names | Where-Object { $_.t -eq 'ControlType.Button' -and $_.n -eq $env:WANT -and $_.on -and -not $_.off }).Count -gt 0){ break }",
    "  Start-Sleep -Seconds 2",
    "}",
    "[Console]::Out.Write((ConvertTo-Json -InputObject @($names) -Compress))",
  ].join('\n') + '\n',
  // 按 X（送 WM_CLOSE 給主視窗）；送不出去回 fail
  // 輸出「結果|送出那一刻的時間」
  close: PS_HEAD + "$p=Get-Process -Id ([int]$env:PID_X)\n$sent=NowMs\nif($p.CloseMainWindow()){ [Console]::Out.Write('ok|'+$sent) } else { [Console]::Out.Write('fail|0') }\n",
  // Alt+F4：視窗拉到最前面後真的按 Alt+F4；拉不到前面才改送系統「關閉」訊息（會在結果註明）
  altf4: PS_HEAD + WIN32 + [
    "$h=[IntPtr][int64]$env:HWND",
    "if(Front $h){",
    "  $sent=NowMs; [FrW]::keybd_event(0x12,0,0,[UIntPtr]::Zero); [FrW]::keybd_event(0x73,0,0,[UIntPtr]::Zero); [FrW]::keybd_event(0x73,0,2,[UIntPtr]::Zero); [FrW]::keybd_event(0x12,0,2,[UIntPtr]::Zero)",
    "  [Console]::Out.Write('keys|'+$sent)",
    "} else { $sent=NowMs; if([FrW]::PostMessage($h,0x0112,[IntPtr]0xF060,[IntPtr]0)){ [Console]::Out.Write('syscommand|'+$sent) } else { [Console]::Out.Write('fail|0') } }",
  ].join('\n') + '\n',
  // 選單「結束分潤小幫手」：先用無障礙介面點開選單、直接點「結束」；不行再用鍵盤打開選單（Alt → 下），
  // 一樣要在這個程式自己的選單裡找到「結束」項目、直接點它；點不了時，要確認它是目前選到的那一項才按 Enter。都不行就回空白（＝沒按到）
  menuQuit: PS_HEAD + WIN32 + UIA + [
    "$h=[IntPtr][int64]$env:HWND",
    "$how=''; $sent=0",
    "try {",
    "  $win=$A::FromHandle($h); $m=FindIn $win $env:MENU_LABEL $null",
    "  if($m){ $openHow=''; if(TryInvoke $m){ $openHow='invoke' } elseif(TryExpand $m){ $openHow='expand' }",
    "    if($openHow){ Start-Sleep -Milliseconds 1200; $q=FindQuit; if($q){ $sent=NowMs; if(TryInvoke $q){ $how='uia:'+$openHow+'+invoke' } } } }",
    "} catch {}",
    "if(-not $how -and (Front $h)){",
    "  Key 0x12; Start-Sleep -Milliseconds 600; Key 0x28; Start-Sleep -Milliseconds 1000",
    "  $q=$null; try { $q=FindQuit } catch {}",
    "  if($q){",
    "    $sent=NowMs; if(TryInvoke $q){ $how='keyboard-open+invoke' }",
    "    else { $sel=$false; try { $sel=$q.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected } catch {}",
    "      if(($q.Current.HasKeyboardFocus -or $sel) -and (FgPid) -eq [int]$env:APP_PID){ $sent=NowMs; Key 0x0D; $how='keyboard-enter' } }",
    "  }",
    "  if(-not $how){ Key 0x1B; Key 0x1B }",
    "}",
    "[Console]::Out.Write($how+'|'+$sent)",
  ].join('\n') + '\n',
  startLnk: PS_HEAD + "Start-Process -FilePath $env:LNK\n[Console]::Out.Write('ok')\n",
};

// 非同步跑 PowerShell（不卡住本機更新來源）；失敗、逾時、結束代碼不是 0 都回 null
let psSeq = 0;
function ps(name, env, timeoutMs = 120000) {
  return new Promise(resolve => {
    const file = path.join(OUT_DIR, '_ps-' + name + '-' + (psSeq++) + '.ps1');
    fs.writeFileSync(file, PS[name], 'utf8');
    let out = '', err = '', done = false, timer = null;
    const finish = (val, why) => {
      if (done) return; done = true; clearTimeout(timer);
      try { fs.unlinkSync(file); } catch { /* 刪不掉不影響 */ }
      if (err.trim()) log('PowerShell(' + name + ') 錯誤輸出（第一行）：', redact(err.trim().split(/\r?\n/)[0]).slice(0, 200));
      if (why) log('PowerShell(' + name + ') 沒有跑完：', why);
      resolve(val);
    };
    const c = cp.spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file],
      { env: { ...process.env, ...(env || {}) }, windowsHide: true });
    c.stdout.setEncoding('utf8'); c.stderr.setEncoding('utf8');
    c.stdout.on('data', d => { out += d; });
    c.stderr.on('data', d => { err += d; });
    c.on('error', e => finish(null, e.message));
    c.on('close', code => finish(code === 0 ? out.replace(/^\uFEFF/, '').trim() : null, code === 0 ? '' : '結束代碼 ' + code));
    timer = setTimeout(() => { try { c.kill(); } catch { /* 已結束 */ } finish(null, '逾時'); }, timeoutMs);
  });
}
// 查詢失敗回 null（跟「查到 0 個」分開）：清單查詢就算沒東西也會輸出 []，所以空字串也算失敗
const psJson = async (name, env, ms) => { const t = await ps(name, env, ms); if (!t) return null; try { return JSON.parse(t); } catch { log('PowerShell(' + name + ') 輸出讀不懂'); return null; } };

// 只認分潤小幫手：資料夾裡要有主程式，app.asar 的 name／productName 都要對
function isOurInstall(dir) {
  try {
    if (!dir || !fs.existsSync(path.join(dir, APP_EXE))) return false;
    const p = readAsarPackageJson(fs.readFileSync(path.join(dir, 'resources', 'app.asar')));
    return p.name === PKG_NAME && p.productName === OLD_NAME;
  } catch { return false; }
}
function findInstall() {
  const bases = [path.join(LOCALAPPDATA, 'Programs'), process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean);
  const first = bases.map(b => path.join(b, OLD_NAME)).find(isOurInstall);
  if (first) return first;
  for (const base of bases) {
    let names = [];
    try { names = fs.readdirSync(base); } catch { continue; }
    for (const n of names) { const dir = path.join(base, n); if (isOurInstall(dir)) return dir; }
  }
  return '';
}
const findExe = dir => { const f = path.join(dir, APP_EXE); return fs.existsSync(f) ? f : ''; };
const procsUnder = dir => psJson('procs', { APP_DIR: dir, APP_EXE, APP_NAME: OLD_NAME }); // null＝查詢失敗（不能當成「程式已經結束」）
async function windowsUnder(dir) { const d = dir.toLowerCase().replace(/\\+$/, '') + '\\'; return ((await psJson('windows')) || []).filter(w => String(w.path || '').toLowerCase().startsWith(d)); }
// 回傳 true（還有）／false（都結束了）／null（查不到）；known 會一路累積
async function installersRunning(rootPid, sinceMs, known, timeoutMs) {
  const r = await psJson('installers', { ROOT_PID: String(rootPid), SINCE_MS: String(sinceMs), KNOWN: [...known].join(','), PENDING_DIR: path.join(cacheDir(), 'pending'), APP_DIR: INSTALL_DIR_FOR_WATCH, APP_EXE }, timeoutMs);
  if (!r || !Array.isArray(r.known)) return null;
  for (const k of r.known) known.add(Number(k));
  return (r.alive || []).length > 0;
}
let INSTALL_DIR_FOR_WATCH = '';
// 只關「確認是分潤小幫手主程式執行檔」的程式（完整路徑對得上），一個一個關、不連帶關子程式（/T），
// 所以更新時正在跑的安裝程式、解除安裝程式不會被誤關；讀不到路徑的同名程式不動它
async function stopAppProcs(dir) {
  for (let round = 0; round < 5; round++) {
    const list = await procsUnder(dir);
    if (list && !list.length) return true;
    for (const p of (list || []).filter(x => x.exact === true)) cp.spawnSync('taskkill', ['/F', '/PID', String(p.pid)], { windowsHide: true });
    await sleep(2000);
  }
  log('關不掉分潤小幫手（或查不到程式清單）');
  return false;
}
async function waitWindow(dir, ms = 90000, wantTitle = '') {
  const end = Date.now() + ms; let last = [];
  while (Date.now() < end) {
    last = await windowsUnder(dir);
    if (last.length && (!wantTitle || last.some(w => w.title === wantTitle))) return last;
    await sleep(2000);
  }
  return last;
}
// 等「這次開的那個程式」自己的視窗（程式編號要一樣），標題要符合
async function waitOwnWindow(dir, L, okTitle, ms = 90000) {
  const end = Date.now() + ms; let all = [];
  while (Date.now() < end) {
    all = await windowsUnder(dir);
    const w = all.find(x => x.pid === L.pid && okTitle(x.title));
    if (w) return { win: w, all };
    if (L.code !== undefined) break;
    await sleep(2000);
  }
  return { win: null, all };
}
async function waitGone(dir, ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { const l = await procsUnder(dir); if (l && !l.length) return Math.round((Date.now() - t0) / 100) / 10; await sleep(500); }
  return -1;
}
// 自己開的程式：記下主程式的結束代碼（正常結束＝0；當掉、被強制關掉都不是 0）
function launch(exe) {
  const L = { pid: 0, code: undefined, exited: null };
  const c = cp.spawn(exe, [], { detached: true, stdio: 'ignore' });
  L.pid = c.pid;
  L.exited = new Promise(res => {
    c.on('exit', (code, sig) => { L.code = sig || code; res(L.code); });
    c.on('error', e => { L.code = 'error:' + e.message; res(L.code); });
  });
  c.unref();
  return L;
}
const waitExit = (L, ms) => Promise.race([L.exited, sleep(ms).then(() => L.code)]);
// 程式當掉會在使用者資料夾的 Crashpad\reports 留下報告
const userDir = () => { try { const n = fs.readdirSync(APPDATA).find(x => x === OLD_NAME); return n ? path.join(APPDATA, n) : ''; } catch { return ''; } };
const crashCount = () => { let n = 0; (function walk(d) { try { for (const x of fs.readdirSync(d)) { const p = path.join(d, x); if (fs.statSync(p).isDirectory()) walk(p); else if (/\.dmp$/i.test(x)) n++; } } catch { /* 沒有就是 0 */ } })(path.join(APPDATA, OLD_NAME, 'Crashpad')); return n; };
// 送出結束後：主程式（這次開的那一個）結束代碼 0、它原本的子程式也都結束、沒有新的當掉報告（等 3 秒讓報告寫完），
// 而且全部要在「真正送出結束動作那一刻」（PowerShell 裡記的時間）起算的時限內完成。只看送出前就在跑的程式編號，之後新開的（安裝程式等）不算
async function quitResult(L, dir, ms, crashesBefore, beforePids, tStart) {
  const deadline = tStart + ms;
  const code = await waitExit(L, Math.max(0, deadline - Date.now()));
  const mainGone = L.code !== undefined;
  let left = ['?'], doneAt = 0;
  while (mainGone && Date.now() <= deadline) {
    const l = await procsUnder(dir);
    left = l === null ? ['?'] : l.filter(p => beforePids.includes(p.pid));
    if (!left.length) { doneAt = Date.now(); break; }
    await sleep(300);
  }
  const secs = doneAt && doneAt <= deadline ? Math.round((doneAt - tStart) / 100) / 10 : -1;
  if (secs < 0) { log('結束不了時的視窗標題：', (await windowsUnder(dir)).map(w => w.title).join(' / ') || '（沒有視窗）'); await stopAppProcs(dir); }
  await sleep(3000);
  const crashed = crashCount() > crashesBefore;
  const ok = secs >= 0 && code === 0 && !crashed;
  return { ok, secs, code, crashed, text: (secs >= 0 ? '從送出結束起 ' + secs + ' 秒全部結束' : !mainGone ? (ms / 1000) + ' 秒內主程式沒結束（已強制關掉）' : (ms / 1000) + ' 秒內子程式沒全部結束或查不到程式清單（已強制關掉）') + '；主程式結束代碼 ' + (code === undefined ? '（沒拿到）' : code) + (crashed ? '；留下當掉報告（不是正常結束）' : '；沒有當掉報告') };
}
// 送出結束前的程式編號清單：查不到、或清單裡沒有這次開的主程式，就不能判定
const pidsNow = async (dir, L) => { const l = await procsUnder(dir); const pids = l ? l.map(p => p.pid) : null; return pids && pids.includes(L.pid) ? pids : null; };
async function loginCheck(win, needName = true) {
  const texts = (await psJson('texts', { HWND: String(win.hwnd), WANT: LOGIN_BUTTON }, 180000)) || [];
  const j = judgeLoginTexts(texts, needName);
  return j;
}
// 截圖不公開：只在「確認過的登入畫面」拍程式視窗本身，算出畫面有幾種顏色（確認不是空白），然後立刻刪掉，不上傳
async function shotLogin(win, label, login) {
  if (!win || !login.ok) return '沒拍（不是確認過的登入畫面）';
  const f = path.join(os.tmpdir(), 'fenrun-realcheck-' + process.pid + '-' + (psSeq + 1) + '.png');
  const r = await ps('shotWindow', { HWND: String(win.hwnd), SHOT: f });
  try { fs.rmSync(f, { force: true }); } catch { /* 刪不掉也不在上傳範圍 */ }
  const m = /^(printwindow(?:-blank)?) (\d+)x(\d+) colors=(\d+)$/.exec(String(r || ''));
  log('程式視窗畫面檢查', label, r || '失敗');
  if (!m) return '畫面檢查失敗';
  return m[1] === 'printwindow-blank' ? '畫面一片空白（' + m[2] + 'x' + m[3] + '）' : '畫面有內容（' + m[2] + 'x' + m[3] + '，' + m[4] + ' 種顏色，截圖沒公開）';
}
async function openAndCheck(dir, L, version, label, needName = true) {
  const okTitle = version === OLD_VERSION ? (t => t.includes(OLD_NAME) && t.includes('v' + OLD_VERSION)) : (t => t === expectedTitle(version));
  const { win, all } = await waitOwnWindow(dir, L, okTitle);
  const seen = all.map(w => w.title).join(' / ') || '（沒有）';
  if (!win) return { ok: false, detail: '這次開的程式沒有出現正確標題的視窗；看到的視窗：' + seen };
  const login = await loginCheck(win, needName);
  const shot = await shotLogin(win, label, login);
  return { ok: login.ok && !/空白|失敗/.test(shot), win, detail: '視窗標題：' + win.title + '；' + login.detail + '；' + shot };
}
function asarInfo(dir) {
  const f = path.join(dir, 'resources', 'app.asar');
  const buf = fs.readFileSync(f);
  const p = readAsarPackageJson(buf);
  return { version: p.version, productName: p.productName, sha256: crypto.createHash('sha256').update(buf).digest('hex') };
}
function checkNewInstall(dir, version) {
  const a = asarInfo(dir);
  const problems = [];
  if (a.version !== version) problems.push('版本是 ' + a.version + '，應該是 ' + version);
  if (a.productName !== OLD_NAME) problems.push('productName 變成 ' + a.productName);
  if (version === NEW_VERSION && NEW_ASAR_SHA256 && a.sha256 !== NEW_ASAR_SHA256) problems.push('app.asar 跟打包驗過的不一樣（sha256 ' + a.sha256.slice(0, 16) + '…，應該是 ' + NEW_ASAR_SHA256.slice(0, 16) + '…）');
  let fuse = { ok: true, detail: '' };
  if (version === NEW_VERSION) { fuse = judgeFuses(readFuses(fs.readFileSync(findExe(dir)))); if (!fuse.ok) problems.push(fuse.detail); }
  return { ok: problems.length === 0, detail: problems.length ? problems.join('；') : '版本 ' + a.version + (version === NEW_VERSION && NEW_ASAR_SHA256 ? '、app.asar 跟打包驗過的一模一樣（sha256 ' + a.sha256.slice(0, 16) + '…）、' + fuse.detail : '（sha256 ' + a.sha256.slice(0, 16) + '…）') };
}
function installerOf(version) {
  const f = path.join(DL_DIR, 'fenrun-helper-setup-' + version + '.exe');
  if (!fs.existsSync(f)) throw new Error('找不到安裝檔 fenrun-helper-setup-' + version + '.exe');
  return f;
}
// 靜默安裝：安裝程式結束代碼要是 0，裝完的版本要是這一版
// 安裝前後的「痕跡」：安裝位置底下有哪些資料夾、現有安裝的主要檔案大小和修改時間；前後一樣＝什麼都沒動到
function installFootprint() {
  const bases = [path.join(LOCALAPPDATA, 'Programs'), process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean);
  const lnkRoots = [path.join(process.env.USERPROFILE || '', 'Desktop'), path.join(process.env.PUBLIC || '', 'Desktop'),
    path.join(process.env.APPDATA || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs'), path.join(process.env.ProgramData || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs')];
  const out = {};
  // 一個資料夾底下所有檔案（含子資料夾）的大小＋修改時間
  // tolerant＝捷徑資料夾：系統本來就有讀不到的子資料夾，跳過不算失敗（捷徑本身讀不到才算）；安裝資料夾一律不准有讀不到的
  const walk = (root, filter, tolerant) => {
    const acc = [];
    const go = d => { let list; try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { if (tolerant && d !== root && (e.code === 'EPERM' || e.code === 'EACCES')) return; throw e; } for (const e of list) { const f = path.join(d, e.name); if (e.isDirectory()) go(f); else if (!filter || filter(e.name)) { const st = fs.statSync(f); acc.push(path.relative(root, f) + '=' + st.size + '@' + st.mtimeMs); } } };
    go(root); return acc.sort();
  };
  // 在不在：只有「確定不存在」（ENOENT）才算不存在，其他讀取錯誤一律往外丟
  const exists = p => { try { fs.statSync(p); return true; } catch (e) { if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return false; throw e; } };
  try {
    for (const b of bases) out['base:' + b] = exists(b) ? fs.readdirSync(b).sort() : '（沒有這個資料夾）';
    for (const b of bases) for (const n of (Array.isArray(out['base:' + b]) ? out['base:' + b] : [])) {
      const d = path.join(b, n);
      if (fs.statSync(d).isDirectory() && (n === OLD_NAME || n === PKG_NAME || exists(path.join(d, APP_EXE)))) out['dir:' + d] = walk(d);
    }
    for (const r of lnkRoots) out['lnk:' + r] = exists(r) ? walk(r, n => n.includes('分潤'), true) : '（沒有這個資料夾）';
  } catch { return null; } // 有任何一處讀不到＝分不出來有沒有動到 → 不准重試
  return JSON.stringify(out);
}
const INSTALLER_CRASH = 3221225477; // 0xC0000005 記憶體存取錯誤
const knownDir = () => path.join(LOCALAPPDATA, 'Programs', PKG_NAME);
// 會刪東西的清理只准在 GitHub 提供的一次性雲端機上做
const ON_THROWAWAY = process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_ENVIRONMENT === 'github-hosted';
const UNINSTALLER = 'Uninstall ' + OLD_NAME + '.exe'; // electron-builder 的解除安裝程式固定叫這個名字
const existsStrict = p => { try { fs.statSync(p); return true; } catch (e) { if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return false; throw e; } };
// 當掉時裝到哪裡：安裝資料夾在不在、幾個檔、主程式／app.asar／解除安裝程式有沒有（只記數量和大小，不記路徑）
function partialInfo() {
  const d = knownDir();
  try {
    if (!existsStrict(d)) return '安裝資料夾還沒建立';
    let n = 0; const go = x => { for (const e of fs.readdirSync(x, { withFileTypes: true })) { if (e.isDirectory()) go(path.join(x, e.name)); else n++; } }; go(d);
    const asar = path.join(d, 'resources', 'app.asar');
    return '安裝資料夾有 ' + n + ' 個檔；主程式' + (existsStrict(path.join(d, APP_EXE)) ? '有' : '沒有') + '；app.asar ' + (existsStrict(asar) ? fs.statSync(asar).size + ' 位元組' : '沒有') + '；解除安裝程式' + (existsStrict(path.join(d, UNINSTALLER)) ? '有' : '沒有');
  } catch (e) { return '讀不到安裝資料夾（' + (e.code || 'error') + '）'; }
}
// 這台現在完全沒裝分潤小幫手？（找不到安裝、已知安裝資料夾不存在、沒有指到那裡的捷徑）；讀不到＝null
async function machineClean() {
  try { if (findInstall() || existsStrict(knownDir())) return false; } catch { return null; }
  const l = await psJson('shortcuts', { LNK_MATCH: '分潤', APP_DIR: knownDir(), APP_EXE });
  if (l === null) return null;
  return l.length === 0;
}
// 清掉當掉留下的半套「全新安裝」：只在一次性雲端機、只動已知安裝資料夾、只刪指到那個資料夾的捷徑；回傳 { ok, detail }
async function cleanLeftover() {
  if (!ON_THROWAWAY) return { ok: false, detail: '不是一次性雲端機，不清' };
  const d = knownDir(), notes = [];
  try {
    if (existsStrict(path.join(d, UNINSTALLER))) {
      const u = cp.spawnSync(path.join(d, UNINSTALLER), ['/S', '_?=' + d], { timeout: 3 * 60 * 1000, windowsHide: true });
      notes.push('解除安裝程式 ' + (u.error ? '開不起來（' + (u.error.code || 'error') + '）' : '結束代碼 ' + u.status));
    }
    const l = await psJson('shortcuts', { LNK_MATCH: '<>', APP_DIR: d, APP_EXE }); // 檔名不可能有 <>＝名字不比對，只認「指到安裝資料夾」的捷徑
    if (l === null) return { ok: false, detail: notes.concat('讀不到捷徑清單').join('；') };
    let gone = 0;
    for (const i of l) { if (i.full && /\.lnk$/i.test(i.full)) { fs.rmSync(i.full, { force: true }); gone++; } }
    if (gone) notes.push('刪了 ' + gone + ' 個指到安裝資料夾的捷徑');
    if (existsStrict(d)) { fs.rmSync(d, { recursive: true, force: true }); notes.push('刪了剩下的安裝資料夾'); }
    const clean = await machineClean();
    return { ok: clean === true, detail: notes.concat(clean === true ? '回到沒裝過的樣子' : clean === false ? '還有殘留' : '讀不到清理後的狀態').join('；') };
  } catch (e) { return { ok: false, detail: notes.concat('清理出錯（' + (e.code || 'error') + '）').join('；') }; }
}
// 當機傾印：存在雲端機暫存資料夾（不上傳），只讀出代碼、模組檔名、版本、位置
const DUMP_DIR = path.join(os.tmpdir(), 'fenrun-dumps');
let dumpSetupResult = null;
async function setupDumps() {
  if (dumpSetupResult) return dumpSetupResult;
  try { fs.mkdirSync(DUMP_DIR, { recursive: true }); } catch { /* 下面會回報 */ }
  const r = await ps('dumpsetup', { DUMP_DIR, N1: path.basename(installerOf(OLD_VERSION)), N2: path.basename(installerOf(NEW_VERSION)) });
  log('當機傾印設定：', r || '查詢失敗');
  return (dumpSetupResult = r || '查詢失敗');
}
async function dumpsSince(exeName, sinceMs, waitMs = 15000) {
  const until = Date.now() + waitMs; let files = [];
  do {
    try { files = fs.readdirSync(DUMP_DIR).filter(f => f.toLowerCase().startsWith(exeName.toLowerCase() + '.') && /\.dmp$/i.test(f) && fs.statSync(path.join(DUMP_DIR, f)).mtimeMs >= sinceMs - 2000); } catch { files = []; }
    if (files.length) break; await sleep(1000);
  } while (Date.now() < until);
  return files.map(f => { try { return readMinidump(fs.readFileSync(path.join(DUMP_DIR, f))); } catch { return null; } });
}
const showDumps = list => !list.length ? '沒有留下當機傾印' : list.map(d => d ? '傾印：代碼 ' + d.code + '、模組 ' + d.module + (d.version ? ' ' + d.version : '') + (d.offset ? '、位置 ' + d.offset : '') : '傾印讀不懂').join('／');
// 安裝程式在雲端機上偶爾會當掉（3221225477）：
// ・前後痕跡完全沒變（什麼都沒裝上）→ 等 15 秒重試
// ・全新安裝（裝之前這台完全沒裝過、而且痕跡讀得到）裝到一半當掉 → 只在一次性雲端機上清掉半套、確認回到沒裝過的樣子才重試
// ・蓋裝裝到一半當掉 → 不清、不重試
// 最多 3 次；「第一次就成功」另外判定，重試才成功一樣算沒過。每次都記：結束代碼、秒數、裝到哪、當機傾印。
async function silentInstall(version, opts = {}) {
  const exe = installerOf(version);
  log('靜默安裝', path.basename(exe), '…');
  const tries = [];
  let r = null, dir = '', v = '', wasClean = null;
  for (let n = 1; n <= 3; n++) {
    const before = installFootprint();
    if (n === 1) wasClean = before === null ? null : await machineClean();
    const t0 = Date.now();
    try { r = cp.spawnSync(exe, ['/S'], { timeout: 5 * 60 * 1000, windowsHide: opts.hide !== false }); } catch (e) { r = { status: null, error: e }; }
    const secs = Math.round((Date.now() - t0) / 100) / 10;
    if (r.error) { tries.push('第' + n + '次開不起來（' + (r.error.code || 'error') + '，' + secs + ' 秒）'); break; }
    dir = '';
    for (let i = 0; i < (r.status === 0 ? 60 : 5); i++) { dir = findInstall(); if (dir) break; await sleep(2000); }
    v = ''; try { v = dir ? asarInfo(dir).version : ''; } catch { v = ''; }
    if (r.status === 0 && dir && v === version) { tries.push('第' + n + '次成功（' + secs + ' 秒）'); break; }
    const partial = partialInfo();
    const afterFp = installFootprint();
    let untouched = before !== null && afterFp !== null && afterFp === before;
    let extra = '';
    if (r.status === INSTALLER_CRASH) extra += '；' + showDumps(await dumpsSince(path.basename(exe), t0));
    let canRetry = r.status === INSTALLER_CRASH && untouched;
    if (r.status === INSTALLER_CRASH && !untouched && wasClean === true && before !== null && n < 3) {
      const c = await cleanLeftover();
      extra += '；清理：' + c.detail;
      canRetry = c.ok;
    }
    tries.push('第' + n + '次結束代碼 ' + r.status + '（' + secs + ' 秒）' + (untouched ? '、什麼都沒裝上' : before === null || afterFp === null ? '、讀不到安裝前後的檔案' : '、裝到一半：' + partial) + extra);
    log('靜默安裝沒成功：', tries[tries.length - 1]);
    if (!canRetry || n === 3) break;
    await sleep(15000);
  }
  const installed = !!r && r.status === 0 && !!dir && v === version;
  const firstTryOk = installed && tries.length === 1;
  return { dir, ok: installed, firstTryOk, tries, detail: '安裝程式結束代碼 ' + (r ? r.status : '無') + '；' + (dir ? '裝好的版本 ' + (v || '讀不到') : '找不到安裝資料夾') + (tries.length > 1 ? '；試了 ' + tries.length + ' 次：' + tries.join('｜') : '') };
}
async function uninstall(dir) {
  if (!isOurInstall(dir)) return { ok: false, detail: '這個資料夾不是分潤小幫手，不動它' };
  await stopAppProcs(dir);
  const un = fs.existsSync(path.join(dir, UNINSTALLER)) ? UNINSTALLER : ''; // 只認固定名字的解除安裝程式
  if (!un) return { ok: false, detail: '找不到解除安裝程式' };
  const r = cp.spawnSync(path.join(dir, un), ['/S', '_?=' + dir], { timeout: 3 * 60 * 1000, windowsHide: true });
  // 解除安裝程式結束後起算 10 秒內，app.asar 和主程式都要消失（截止那一刻再檢查最後一次）
  const until = Date.now() + 10000;
  const isGone = () => !fs.existsSync(path.join(dir, 'resources', 'app.asar')) && !fs.existsSync(path.join(dir, APP_EXE));
  let gone = isGone();
  while (!gone && Date.now() < until) { await sleep(Math.min(500, Math.max(0, until - Date.now()))); gone = isGone(); }
  return { ok: r.status === 0 && gone, detail: '解除安裝程式結束代碼 ' + r.status + '；主程式和程式檔' + (gone ? '都已清掉' : '還在') };
}
// 同一個檔？先用系統的真實路徑（會把短檔名、大小寫統一）比，取不到才用字面比
function realLower(p) { try { return fs.realpathSync.native(p).toLowerCase(); } catch { return String(p || '').toLowerCase(); } }
async function snapshotShortcuts(dir, file) {
  const raw = await psJson('shortcuts', { LNK_MATCH: '分潤', APP_DIR: dir, APP_EXE });
  if (raw === null) throw new Error('讀不到捷徑清單');
  const appExe = realLower(path.win32.join(dir, APP_EXE));
  const has = t => !!t && fs.existsSync(t);
  const list = raw.map(i => {
    const ws = String(i.ws || ''), sp = String(i.sp || '');
    const wsExists = has(ws), spExists = has(sp);
    const target = wsExists ? ws : spExists ? sp : (ws || sp);
    return {
      ...i, where: i.where === 'desktop' ? '桌面' : '開始選單', target,
      wsExists, spExists, agree: !!ws && !!sp ? realLower(ws) === realLower(sp) : null,
      targetExists: has(target), targetIsApp: has(target) && realLower(target) === appExe,
      err: 'WScript ' + i.wsState + '、檔案總管 ' + i.spState,
    };
  });
  // 公開紀錄只寫允許的欄位：捷徑名、兩種讀法的狀態、指到的「檔名」（不寫資料夾）、判定結果
  const pub = list.map(i => ({ where: i.where, rel: path.win32.basename(String(i.rel)), wsState: i.wsState, wsFile: path.win32.basename(String(i.ws || '')), wsExists: i.wsExists, spState: i.spState, spFile: path.win32.basename(String(i.sp || '')), spExists: i.spExists, agree: i.agree, targetExists: i.targetExists, targetIsApp: i.targetIsApp }));
  fs.writeFileSync(path.join(OUT_DIR, file), JSON.stringify(redactDeep(pub), null, 2), 'utf8');
  return list;
}
// 使用者資料夾裡每個檔案的「大小＋修改時間」（整個資料夾往下找，最多 20000 個）
function snapFiles(root) {
  if (!root) return null;
  const m = new Map();
  (function walk(d) { let xs = []; try { xs = fs.readdirSync(d); } catch { return; } for (const x of xs) { if (m.size >= 20000) return; const p = path.join(d, x); let st; try { st = fs.statSync(p); } catch { continue; } if (st.isDirectory()) walk(p); else m.set(path.relative(root, p), st.size + ':' + st.mtimeMs); } })(root);
  return m;
}
const showList = list => list.length ? list.map(i => i.where + '／' + path.win32.basename(String(i.rel))).join('；') : '（一個都沒有）';
const journal = () => { try { const d = userDir(); return d ? JSON.parse(fs.readFileSync(path.join(d, '更新狀態.json'), 'utf8')) : null; } catch { return null; } };
const showJournal = j => j ? JSON.stringify({ phase: j.phase, version: j.version, 這一輪寫的: j.這一輪寫的, 安裝檔送完: j.安裝檔送完 }) : '（還沒有）';
// 下載好＝這一輪寫的更新狀態（檔案時間在這一輪開始之後）是 downloaded＋版本對，而且本機更新來源這一輪真的把安裝檔完整送出去了
const journalTime = () => { try { return fs.statSync(path.join(userDir(), '更新狀態.json')).mtimeMs; } catch { return 0; } };
async function waitDownloaded(version, ms, since, feed, exeName) {
  const t0 = Date.now(); let j = null;
  const sent = () => feed.fullySent(exeName);
  while (Date.now() - t0 < ms) { j = journal(); if (j && j.phase === 'downloaded' && j.version === version && journalTime() >= since && sent()) return { ok: true, secs: Math.round((Date.now() - t0) / 1000), j }; await sleep(5000); }
  return { ok: false, secs: Math.round((Date.now() - t0) / 1000), j: j && { ...j, 這一輪寫的: journalTime() >= since, 安裝檔送完: sent() } };
}

// 新版還沒公開上架：用草稿裡的新版安裝檔當「本機更新來源」，只改雲端機這份測試安裝的 resources/app-update.yml
const FEED_PORT = 8899;
function startLocalFeed(files, latestYml) {
  const served = [];
  const server = require('node:http').createServer((req, res) => {
    const name = decodeURIComponent(String(req.url || '').split('?')[0].replace(/^\/+/, ''));
    const e = { at: new Date().toISOString().slice(11, 19), method: req.method, name, status: 404, size: 0, bytes: 0, finished: false, secs: 0 };
    served.push(e);
    const t0 = Date.now();
    const body = name === 'latest.yml' ? Buffer.from(latestYml, 'utf8') : null;
    const f = body ? null : files[name];
    if (!body && !f) { res.writeHead(404); return res.end(); }
    e.status = 200; e.size = body ? body.length : fs.statSync(f).size;
    res.on('close', () => { e.finished = res.writableFinished; e.secs = (Date.now() - t0) / 1000; });
    res.writeHead(200, { 'Content-Length': e.size, 'Content-Type': body ? 'text/yaml' : 'application/octet-stream' });
    if (req.method === 'HEAD') return res.end();
    if (body) { e.bytes = body.length; return res.end(body); }
    const st = fs.createReadStream(f);
    st.on('data', c => { e.bytes += c.length; });
    st.pipe(res);
  });
  server.listen(FEED_PORT, '127.0.0.1');
  // 真的把整個安裝檔送出去了：GET、200、送出的位元組＝檔案大小、連線正常收尾
  const fullySent = n => served.some(e => e.method === 'GET' && e.name === n && e.status === 200 && e.finished && e.size > 0 && e.bytes === e.size);
  const text = () => served.map(e => e.at + ' ' + e.method + ' ' + e.name + ' ' + e.status + (e.status === 200 ? '，送出 ' + e.bytes + '/' + e.size + ' 位元組，' + (e.finished ? '送完' : '沒送完') + '，' + e.secs.toFixed(1) + ' 秒' : '')).join('\n');
  let closed = false;
  return { served, fullySent, text, close: () => closed ? Promise.resolve() : new Promise(r => { closed = true; server.close(() => r()); server.closeAllConnections?.(); }) };
}
function pointToLocalFeed(dir) {
  const yml = path.join(dir, 'resources', 'app-update.yml');
  const before = fs.existsSync(yml) ? fs.readFileSync(yml, 'utf8') : '';
  const cache = (/^updaterCacheDirName:.*$/m.exec(before) || [''])[0];
  fs.writeFileSync(yml, 'provider: generic\nurl: http://127.0.0.1:' + FEED_PORT + '/\n' + (cache ? cache + '\n' : ''), 'utf8');
}
// 安裝程式重新寫入檔案的證據：被我們改成本機來源的 app-update.yml，裝完要一字不差換回安裝時的原樣
// （0.2.10 和 0.2.11 的更新設定一樣，所以兩個情境都拿「剛裝好時」的內容比）
const readYml = dir => { try { return fs.readFileSync(path.join(dir, 'resources', 'app-update.yml'), 'utf8'); } catch { return null; } };
const feedPointed = dir => { const t = readYml(dir); return t === null ? null : t.includes('127.0.0.1:' + FEED_PORT); };
const feedRestored = (dir, orig) => { const t = readYml(dir); return !!orig && t !== null && t === orig && !t.includes('127.0.0.1'); };
function feedFiles() {
  const exe = 'fenrun-helper-setup-' + NEW_VERSION + '.exe';
  return { files: { [exe]: installerOf(NEW_VERSION) }, latest: fs.readFileSync(path.join(DL_DIR, 'latest.yml'), 'utf8') };
}
// 清掉上一輪的更新暫存與更新狀態；清不掉就丟錯（那一格直接算沒過）
// 更新暫存資料夾：固定名字；安裝好的 app-update.yml 要寫的剛好是它
// 只會動這一個固定名字的資料夾（electron-builder 預設＝套件名-updater）；安裝好的 app-update.yml 寫的不是它就丟錯（讀不到、沒寫、寫別的都算）
const CACHE_NAME = PKG_NAME + '-updater';
function learnCacheName(dir) {
  const y = readYml(dir);
  if (!y) throw new Error('讀不到安裝好的更新設定檔，不動更新暫存');
  // 整份只能有一行提到這個欄位，而且那一行要一字不差（不准多空白、引號、註解）
  const lines = y.split(/\r?\n/).filter(l => l.includes('updaterCacheDirName'));
  if (lines.length !== 1 || lines[0] !== 'updaterCacheDirName: ' + CACHE_NAME) throw new Error('更新設定檔裡的暫存資料夾名稱不是預期的那一個，不動它');
  return CACHE_NAME;
}
const cacheDir = () => path.join(LOCALAPPDATA, CACHE_NAME);
function cleanUpdaterState() {
  const cache = cacheDir(), d = userDir(), j = d ? path.join(d, '更新狀態.json') : '';
  try { fs.rmSync(cache, { recursive: true, force: true }); } catch { /* 下面檢查 */ }
  try { if (j) fs.rmSync(j, { force: true }); } catch { /* 下面檢查 */ }
  if (fs.existsSync(cache) || (j && fs.existsSync(j))) throw new Error('上一輪的更新暫存或更新狀態清不掉');
}
// 在送出結束之前就開始盯安裝程式（等盯的程式真的開始了才回來）
async function startInstallerWatch(installDir, watchSec = 180, waitMs = 300000) {
  INSTALL_DIR_FOR_WATCH = installDir;
  const ready = path.join(OUT_DIR, '_watch-ready-' + (psSeq + 1) + '.txt');
  try { fs.rmSync(ready, { force: true }); } catch { /* 沒有 */ }
  const result = psJson('watchInstaller', { WATCH_SEC: String(watchSec), WAIT_MS: String(waitMs), READY_FILE: ready, PENDING_DIR: path.join(cacheDir(), 'pending') }, (watchSec + waitMs / 1000 + 60) * 1000)
    .then(async w => {
      // 安裝程式結束後，所有安裝／解除安裝相關的程式也要在 60 秒內都結束（避免只等到外層）
      if (!w || !w.seen) return w;
      // 60 秒截止：查詢本身也要在截止前回來，回來時已過截止就不算
      const until = Date.now() + 60000, known = new Set([w.pid]);
      let done = false;
      while (!done && Date.now() < until) {
        const busy = await installersRunning(w.pid, w.startMs, known, Math.max(1000, until - Date.now()));
        if (busy === false && Date.now() <= until) done = true; else await sleep(1000);
      }
      return { ...w, allDone: done };
    });
  let ok = false;
  for (let i = 0; i < 60 && !ok; i++) { ok = fs.existsSync(ready); if (!ok) await sleep(500); }
  try { fs.rmSync(ready, { force: true }); } catch { /* 刪不掉 */ }
  return { ready: ok, result };
}
const showWatch = (w, tSent) => !w ? '盯安裝程式的那支沒跑完' : !w.seen ? '沒看到更新暫存資料夾裡的安裝程式' : !(tSent > 0 && w.startMs >= tSent) ? '安裝程式在送出結束之前就已經開始跑了（不正常）' : !w.finished ? '安裝程式時限內沒跑完' : '安裝程式跑了 ' + w.secs + ' 秒、結束代碼 ' + w.exit + (w.allDone ? '、相關程式都結束了' : '、但還有安裝相關的程式在跑');
// 安裝程式要是「真正送出結束動作那一刻」之後才開始跑的（下載完就自己先跑的不算正常）
const watchOk = (w, tSent) => !!w && tSent > 0 && w.seen === true && w.startMs >= tSent && w.finished === true && w.exit === 0 && w.allDone === true;
// 結束動作的結果：{ how: 用什麼方法（空白＝沒送出）, sent: 真正送出那一刻的時間 }
const parseSent = (out, names) => { const [k, t] = String(out || '').split('|'); const sent = Number(t) || 0; return { how: (k && names(k)) || '', sent }; };
const menuQuit = async win => parseSent(await ps('menuQuit', { HWND: String(win.hwnd), APP_PID: String(win.pid), MENU_LABEL, MENU_QUIT: MENU_QUIT_LABEL }), k => k);
const closeX = async win => parseSent(await ps('close', { PID_X: String(win.pid) }), k => (k === 'ok' ? 'X' : ''));
const altF4 = async win => parseSent(await ps('altf4', { HWND: String(win.hwnd) }), k => (k === 'keys' ? 'Alt+F4 按鍵' : k === 'syscommand' ? 'Alt+F4（視窗拉不到最前面，改送系統關閉訊息）' : ''));
// 程式錯誤記錄不公開：只記行數（要看內容請在自己電腦重現）
function saveAppLog(tag) {
  try { const d = userDir(); const f = d && path.join(d, '程式錯誤.log'); const n = f && fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).length : 0; log(tag + '：程式錯誤記錄 ' + n + ' 行（內容不公開）'); } catch { /* 讀不到不影響 */ }
}

const checks = [];
// 安裝這一步：裝好了沒（決定後面還能不能測）＋「第一次就成功」另外一項（重試才成功算沒過）
async function installStep(id, title, version, judge) {
  let r = null;
  await step(id, title, async () => { r = await silentInstall(version); return judge ? judge(r) : r; });
  if (r) await step(id + '-firsttry', '　└ 安裝程式第一次就成功（沒有當掉、不用重試）', async () => ({ ok: r.firstTryOk === true, detail: (r.tries || []).join('｜') || '沒有紀錄' }));
  return r || { dir: '', ok: false };
}
async function step(id, title, fn) {
  try { const r = await fn(); checks.push({ id, title, ok: !!r.ok, detail: r.detail || '' }); }
  catch (e) { checks.push({ id, title, ok: false, detail: '執行出錯：' + String(e && e.message || e) }); }
  const c = checks[checks.length - 1];
  log((c.ok ? '✅ ' : '❌ ') + title + ' — ' + c.detail);
}
function finish(name) {
  const r = summarize(checks);
  fs.writeFileSync(path.join(OUT_DIR, 'report.json'), JSON.stringify(redactDeep({ scenario: name, oldVersion: OLD_VERSION, newVersion: NEW_VERSION, finishedAt: new Date().toISOString(), allOk: r.allOk, checks }), null, 2), 'utf8');
  const md = redact('# Windows 真機實測：' + name + '（' + OLD_VERSION + ' → ' + NEW_VERSION + '）\n\n' + r.markdown);
  fs.writeFileSync(path.join(OUT_DIR, 'summary.md'), md, 'utf8');
  if (process.env.GITHUB_STEP_SUMMARY) try { fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md); } catch { /* 不影響 */ }
  process.exitCode = r.allOk ? 0 : 1;
}

// ---------- 情境一：手動蓋裝升級 ----------
async function upgrade() {
  let dir = '';
  dir = (await installStep('install-old', '靜默安裝 v' + OLD_VERSION + '（結束代碼 0、裝好的是這一版）', OLD_VERSION)).dir;
  if (!dir) return finish('手動蓋裝升級');
  await step('old-shortcuts', 'v' + OLD_VERSION + ' 裝完的捷徑清單（記錄用）', async () => { const l = await snapshotShortcuts(dir, 'shortcuts-1-舊版裝完.json'); return { ok: l.length > 0, detail: showList(l) }; });
  await step('old-launch', 'v' + OLD_VERSION + ' 開得起來、出現登入畫面', async () => {
    const L = launch(findExe(dir));
    return openAndCheck(dir, L, OLD_VERSION, '1-舊版-v' + OLD_VERSION, false);
  });
  let marker = '';
  await step('marker', '在使用者資料夾放記號檔（蓋裝後檢查用）', async () => {
    const d = userDir(); if (!d) return { ok: false, detail: '程式沒有存過使用者資料' };
    marker = path.join(d, 'realcheck-marker.txt'); fs.writeFileSync(marker, 'v' + OLD_VERSION);
    return { ok: true, detail: '資料夾：' + path.basename(d) };
  });
  await stopAppProcs(dir);
  await installStep('install-new', '蓋裝 v' + NEW_VERSION + '（不先解除安裝；結束代碼 0、裝好的是新版、同一個資料夾）', NEW_VERSION,
    r => ({ ok: r.ok && r.dir === dir, detail: r.detail + '；' + (r.dir === dir ? '跟舊版同一個資料夾' : '跟舊版不同資料夾！') }));
  dir = findInstall() || dir;
  await step('new-install', 'v' + NEW_VERSION + ' 安裝內容：版本、跟打包驗過的一樣、保護開關', async () => checkNewInstall(dir, NEW_VERSION));
  await step('new-shortcuts', '蓋裝後的捷徑：新名在、舊名沒殘留', async () => { const l = await snapshotShortcuts(dir, 'shortcuts-2-蓋裝新版後.json'); const j = judgeShortcuts(l); return { ok: j.ok, detail: (j.problems.length ? j.problems.join('；') + '。' : '') + '清單：' + showList(l) }; });
  let snapBefore = null;
  await step('new-launch', 'v' + NEW_VERSION + ' 視窗標題＝「' + expectedTitle(NEW_VERSION) + '」、出現登入畫面', async () => {
    await stopAppProcs(dir);
    snapBefore = snapFiles(userDir());
    const L = launch(findExe(dir));
    return openAndCheck(dir, L, NEW_VERSION, '2-新版-v' + NEW_VERSION);
  });
  await stopAppProcs(dir);
  await step('userdata', '蓋裝後新版用的還是原本的使用者資料夾（記號檔還在、新版開起來有寫進這個資料夾、沒冒出新名資料夾）', async () => {
    const dirs = fs.readdirSync(APPDATA).filter(n => n.includes('分潤') || /fenrun/i.test(n));
    const j = judgeUserData({ dirs, markerKept: !!marker && fs.existsSync(marker) });
    const after = snapFiles(userDir());
    let touched = 0;
    if (snapBefore && after) for (const [k, v] of after) if (!snapBefore.has(k) || snapBefore.get(k) !== v) touched++;
    return { ok: j.ok && !!snapBefore && touched > 0, detail: j.detail + '；新版開起來前後比對，這個資料夾裡有 ' + touched + ' 個檔案是新增或改過的' };
  });
  await step('lnk-launch', '點新名捷徑（桌面、開始選單）都開得起來', async () => {
    const list = (await snapshotShortcuts(dir, 'shortcuts-3-點之前.json')).filter(i => path.win32.basename(i.rel).replace(/\.lnk$/i, '') === NEW_NAME);
    const out = [];
    for (const w of ['桌面', '開始選單']) if (!list.some(i => i.where === w)) out.push({ ok: false, text: w + '沒有新名捷徑可點' });
    for (const l of list) {
      if (!(await stopAppProcs(dir))) { out.push({ ok: false, text: l.where + '捷徑：點之前關不掉舊的程式' }); continue; }
      const started = (await ps('startLnk', { LNK: l.full })) === 'ok';
      const wins = started ? await waitWindow(dir, 90000, expectedTitle(NEW_VERSION)) : [];
      const j = judgeTitle(wins.map(w => w.title), NEW_VERSION);
      out.push({ ok: started && j.ok, text: l.where + '捷徑：' + (!started ? '點不了' : j.ok ? '開起來了' : '沒開起來') });
      await stopAppProcs(dir);
    }
    return { ok: out.every(r => r.ok), detail: out.map(r => r.text).join('；') };
  });
  await step('uninstall', '解除安裝後捷徑與程式都清乾淨', async () => {
    const u = await uninstall(dir);
    const l = await snapshotShortcuts(dir, 'shortcuts-4-解除安裝後.json');
    return { ok: u.ok && l.length === 0, detail: u.detail + '；剩下的捷徑：' + showList(l) };
  });
  finish('手動蓋裝升級');
}

// ---------- 情境二：程式自己更新（連跑幾次，每次都從乾淨的舊版開始） ----------
async function autoupdate() {
  const rounds = Math.max(1, Number(process.env.ROUNDS || 3));
  const { files, latest } = feedFiles();
  for (let n = 1; n <= rounds; n++) {
    const tag = '第' + n + '次';
    const left = findInstall();
    if (left) { log(tag + '開始前還有上一輪留下的安裝，先解除'); await uninstall(left); }
    let dir = '';
    try { cleanUpdaterState(); } catch (e) { await step('clean-' + n, tag + '：清掉上一輪的更新狀態', async () => ({ ok: false, detail: e.message })); break; }
    { const r = await installStep('install-old-' + n, tag + '：靜默安裝 v' + OLD_VERSION + '（結束代碼 0、裝好的是這一版）', OLD_VERSION); dir = r.ok ? r.dir : ''; }
    if (!dir) break;
    const origYml = readYml(dir);
    learnCacheName(dir);
    pointToLocalFeed(dir);
    const feed = startLocalFeed(files, latest);
    try {
    let L = null, win = null;
    await step('found-' + n, tag + '：v' + OLD_VERSION + ' 開著，自己找到 v' + NEW_VERSION + ' 並下載完（最多等 8 分鐘）', async () => {
      const since = Date.now() - 1000;
      L = launch(findExe(dir));
      win = (await waitOwnWindow(dir, L, t => t.includes(OLD_NAME))).win;
      const d = await waitDownloaded(NEW_VERSION, 8 * 60 * 1000, since, feed, 'fenrun-helper-setup-' + NEW_VERSION + '.exe');
      return { ok: !!win && d.ok, detail: (win ? '有視窗' : '這次開的程式沒有視窗') + '；' + (d.ok ? '開著約 ' + d.secs + ' 秒下載完' : '8 分鐘沒下載完') + '；更新狀態：' + showJournal(d.j) };
    });
    await step('auto-upgraded-' + n, tag + '：按 X 關視窗 → 程式正常結束、安裝程式自動跑完（結束代碼 0）、升級到 v' + NEW_VERSION, async () => {
      if (!L || !win) { await stopAppProcs(dir); return { ok: false, detail: '上一步沒有視窗可關' }; }
      const watch = await startInstallerWatch(dir);
      if (!watch.ready) return { ok: false, detail: '盯安裝程式的那支沒開起來' };
      const crashes = crashCount(), before = await pidsNow(dir, L);
      if (!before) { await stopAppProcs(dir); return { ok: false, detail: '查不到程式清單（或清單裡沒有這次開的程式），無法判定' }; }
      const act = await closeX(win);
      if (!act.how || !act.sent) { await stopAppProcs(dir); return { ok: false, detail: '按 X 沒送出去' }; }
      const q = await quitResult(L, dir, 20000, crashes, before, act.sent);
      const w = await watch.result;
      const now = findInstall() || dir;
      let v = ''; try { v = asarInfo(now).version; } catch { v = ''; }
      const restored = feedRestored(now, origYml);
      return { ok: q.ok && watchOk(w, act.sent) && v === NEW_VERSION && restored, detail: '關視窗後' + q.text + '；' + showWatch(w, act.sent) + '；之後安裝的版本：' + (v || '讀不到') + '；' + (restored ? '更新設定檔已被安裝程式換回原樣（＝真的重新安裝了）' : '更新設定檔沒有換回原樣') };
    });
    dir = findInstall() || dir;
    await step('upgraded-' + n, tag + '：升級後安裝內容對、下次開視窗標題＝「' + expectedTitle(NEW_VERSION) + '」、出現登入畫面、捷徑正常', async () => {
      const inst = checkNewInstall(dir, NEW_VERSION);
      await stopAppProcs(dir);
      const L2 = launch(findExe(dir));
      const o = await openAndCheck(dir, L2, NEW_VERSION, '3-自動更新-' + tag + '-升級後');
      const sc = judgeShortcuts(await snapshotShortcuts(dir, 'shortcuts-自動更新-' + tag + '.json'));
      return { ok: inst.ok && o.ok && sc.ok, detail: inst.detail + '；' + o.detail + '；捷徑' + (sc.ok ? '正常' : '：' + sc.problems.join('、')) };
    });
    fs.writeFileSync(path.join(OUT_DIR, 'local-feed-' + tag + '.txt'), redact(feed.text()), 'utf8');
    } finally { await feed.close(); }
    saveAppLog('autoupdate-' + tag);
    await step('uninstall-' + n, tag + '：解除安裝（下一次從乾淨開始）', async () => uninstall(dir));
  }
  finish('程式自己更新（連跑 ' + rounds + ' 次）');
}

// ---------- 情境三：v NEW 的各種結束方式（不用任何偵錯介面；學員怎麼按就怎麼按） ----------
async function quitpaths() {
  let dir = '';
  try { cleanUpdaterState(); } catch (e) { await step('clean', '清掉之前的更新狀態', async () => ({ ok: false, detail: e.message })); return finish('結束方式'); }
  { const r = await installStep('install', '靜默安裝 v' + NEW_VERSION + '（結束代碼 0、裝好的是這一版）', NEW_VERSION); dir = r.ok ? r.dir : ''; }
  if (!dir) return finish('結束方式');
  await step('install-check', 'v' + NEW_VERSION + ' 安裝內容：版本、跟打包驗過的一樣、保護開關', async () => checkNewInstall(dir, NEW_VERSION));
  // 更新來源先指到本機、但先不給新版（latest.yml 版本＝自己），測結束方式時不會中途下載
  const { files, latest } = feedFiles();
  const origYml = readYml(dir);
  learnCacheName(dir);
  pointToLocalFeed(dir);
  let feed = startLocalFeed(files, latest);
  try {
  const cases = [
    { id: 'x', title: '按 X 關視窗', how: closeX },
    { id: 'altf4', title: 'Alt+F4', how: altF4 },
    { id: 'menu', title: '選單「' + MENU_QUIT_LABEL + '」', how: menuQuit },
  ];
  for (const c of cases) {
    await step('quit-' + c.id, c.title + ' → 程式 15 秒內正常結束（結束代碼 0、沒有當掉報告）', async () => {
      await stopAppProcs(dir);
      const L = launch(findExe(dir));
      const { win, all } = await waitOwnWindow(dir, L, t => t === expectedTitle(NEW_VERSION));
      if (!win) { await stopAppProcs(dir); return { ok: false, detail: '這次開的程式沒有出現正確標題的視窗；看到的視窗：' + (all.map(w => w.title).join(' / ') || '（沒有）') }; }
      await sleep(3000);
      const crashes = crashCount(), before = await pidsNow(dir, L);
      if (!before) { await stopAppProcs(dir); return { ok: false, detail: '查不到程式清單（或清單裡沒有這次開的程式），無法判定' }; }
      const act = await c.how(win), how = act.how;
      if (!how || !act.sent) { await stopAppProcs(dir); return { ok: false, detail: '結束動作沒送出去（沒按到）' }; }
      const q = await quitResult(L, dir, 15000, crashes, before, act.sent);
      const real = !/改送系統關閉訊息/.test(how);
      return { ok: q.ok && real, detail: '用' + how + '；' + q.text + (real ? '' : '；（不算通過：沒有真的按到 Alt+F4，算未完成實測）') };
    });
  }
  // 更新路徑：本機更新來源宣稱有下一版（同一個安裝檔，只把 latest.yml 的版本號加一）。
  // 所以這格測的是「v NEW 自己的更新：下載、用選單結束、結束後自動跑安裝程式並重新寫入檔案」，不是版本真的換新。
  await feed.close();
  const next = NEW_VERSION.replace(/(\d+)$/, d => String(Number(d) + 1));
  feed = startLocalFeed(files, bumpLatestYml(latest, next));
  await step('update-menu', '下一版下載好後用選單結束 → 程式正常結束、安裝程式自動跑完（結束代碼 0）、檔案被重新寫入（同版重裝，測 v' + NEW_VERSION + ' 自己的更新下載與安裝觸發）', async () => {
    await stopAppProcs(dir); cleanUpdaterState();
    const since = Date.now() - 1000;
    const L = launch(findExe(dir));
    const { win } = await waitOwnWindow(dir, L, t => t === expectedTitle(NEW_VERSION));
    if (!win) { await stopAppProcs(dir); return { ok: false, detail: '這次開的程式沒有出現正確標題的視窗' }; }
    const d = await waitDownloaded(next, 8 * 60 * 1000, since, feed, 'fenrun-helper-setup-' + NEW_VERSION + '.exe');
    if (!d.ok) { await stopAppProcs(dir); return { ok: false, detail: '8 分鐘沒下載好；更新狀態：' + showJournal(d.j) }; }
    if (feedPointed(dir) !== true) { await stopAppProcs(dir); return { ok: false, detail: '更新來源設定不是本機（測試前提不成立）' }; }
    const watch = await startInstallerWatch(dir);
    if (!watch.ready) { await stopAppProcs(dir); return { ok: false, detail: '盯安裝程式的那支沒開起來' }; }
    const crashes = crashCount(), before = await pidsNow(dir, L);
    if (!before) { await stopAppProcs(dir); return { ok: false, detail: '查不到程式清單（或清單裡沒有這次開的程式），無法判定' }; }
    const act = await menuQuit(win), how = act.how;
    if (!how || !act.sent) { await stopAppProcs(dir); return { ok: false, detail: '開著約 ' + d.secs + ' 秒下載好；但選單沒按到（沒有送出結束）' }; }
    const q = await quitResult(L, dir, 20000, crashes, before, act.sent);
    const w = await watch.result;
    const now = findInstall() || dir;
    const restored = feedRestored(now, origYml);
    let after = null; try { after = asarInfo(now); } catch { /* 讀不到 */ }
    const intact = !!after && after.version === NEW_VERSION && (!NEW_ASAR_SHA256 || after.sha256 === NEW_ASAR_SHA256);
    return { ok: q.ok && watchOk(w, act.sent) && restored && intact, detail: '開著約 ' + d.secs + ' 秒下載好；用' + how + '結束；' + q.text + '；' + showWatch(w, act.sent) + '；' + (restored ? '更新設定檔已被安裝程式換回原樣（＝真的重新安裝了）' : '更新設定檔沒有換回原樣') + '；裝完的程式檔' + (intact ? '跟打包驗過的一樣' : '不對（' + (after ? after.version + ' ' + after.sha256.slice(0, 16) : '讀不到') + '）') };
  });
  fs.writeFileSync(path.join(OUT_DIR, 'local-feed-quitpaths.txt'), redact(feed.text()), 'utf8');
  } finally { await feed.close(); }
  dir = findInstall() || dir;
  await step('after-update', '自動安裝後再開：視窗標題＝「' + expectedTitle(NEW_VERSION) + '」、出現登入畫面', async () => {
    await stopAppProcs(dir);
    const L = launch(findExe(dir));
    return openAndCheck(dir, L, NEW_VERSION, '4-結束方式-更新後再開');
  });
  await stopAppProcs(dir);
  saveAppLog('quitpaths');
  await uninstall(dir);
  finish('結束方式');
}

// 先檢查每一段 PowerShell 的語法（不執行），有錯就直接停，免得實測跑到一半才出錯
async function checkps() {
  const bad = [];
  for (const name of Object.keys(PS)) {
    const f = path.join(OUT_DIR, '_syntax-' + name + '.ps1');
    fs.writeFileSync(f, PS[name], 'utf8');
    const r = cp.spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
      "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:PSF,[ref]$null,[ref]$e); if($e){ $e | ForEach-Object { [Console]::Out.WriteLine($_.Extent.StartLineNumber.ToString()+': '+$_.Message) }; exit 1 }"],
      { env: { ...process.env, PSF: f }, encoding: 'utf8', windowsHide: true, timeout: 60000 });
    try { fs.unlinkSync(f); } catch { /* 刪不掉不影響 */ }
    if (r.status !== 0) bad.push(name + '：' + String(r.stdout || r.stderr || r.error || '').trim().slice(0, 300));
  }
  console.log(bad.length ? '❌ PowerShell 語法有錯：\n' + bad.join('\n') : '✅ ' + Object.keys(PS).length + ' 段 PowerShell 語法都正確');
  process.exitCode = bad.length ? 1 : 0;
}
// ---------- 情境四：安裝程式穩定度（同一台機器反覆全新安裝） ----------
// 舊版（已公開、當基準）和新版輪流「全新安裝 → 解除安裝」，啟動方式也輪流（藏視窗／不藏），不重試，數各自當掉幾次。
// 每次裝之前都要確認這台回到「完全沒裝過」，做不到就停（不把蓋裝當成全新安裝）。
const parseRounds = () => { const t = String(process.env.INSTALL_ROUNDS || '6').trim(); if (!/^\d+$/.test(t) || +t < 1 || +t > 10) throw new Error('install_rounds 要是 1～10 的整數，收到：' + t); return +t; };
const showAv = a => !a ? '讀不到' : '防毒即時掃描 ' + (a.rtp === true ? '開' : a.rtp === false ? '關' : '讀不到') + '、系統當機回報原本 ' + (a.werDisabled === 1 ? '被關掉' : a.werDisabled === 0 ? '開著' : '沒設定或讀不到') + '、Windows ' + a.os;
// 啟動方式：pipe＝之前一直用的（Node 直接開、接管線）；ignore＝不接管線；shell＝Start-Process（像點兩下）；procdump＝掛著微軟 ProcDump 開（當掉就存傾印）
const PROCDUMP = process.env.PROCDUMP || '';
const PD_DIR = path.join(os.tmpdir(), 'fenrun-pd');
async function runInstaller(ver, how, hide) {
  const exe = installerOf(ver);
  if (how === 'ignore') { try { return cp.spawnSync(exe, ['/S'], { timeout: 5 * 60 * 1000, windowsHide: hide, stdio: 'ignore' }); } catch (e) { return { status: null, error: e }; } }
  if (how === 'shell') { const t = await ps('shellrun', { EXE: exe }, 5 * 60 * 1000); return t !== null && /^-?\d+$/.test(t) ? { status: Number(t) >>> 0 } : { status: null, error: { code: 'shellrun-fail' } }; }
  if (how === 'procdump') {
    if (!PROCDUMP || !fs.existsSync(PROCDUMP)) return { status: null, error: { code: 'no-procdump' } };
    try { fs.mkdirSync(PD_DIR, { recursive: true }); } catch { /* 下面會找不到傾印 */ }
    const r = cp.spawnSync(PROCDUMP, ['-accepteula', '-ma', '-e', '-x', PD_DIR, exe, '/S'], { timeout: 5 * 60 * 1000, windowsHide: hide, encoding: 'utf8' });
    const txt = String(r.stdout || '') + String(r.stderr || '');
    const m = /exit(?:ed)?(?: with)?(?: code)?[:\s]+(0x[0-9a-f]+|-?\d+)/i.exec(txt);
    const lines = txt.split(/\r?\n/).filter(l => /exception|exit|dump/i.test(l)).map(l => redact(l.replace(/[A-Za-z]:\\[^\s]*/g, '<路徑>')).slice(0, 160)).slice(0, 6);
    // 安裝程式的結束代碼從 ProcDump 的輸出讀；讀不到就是 null（之後算「無法判定」，除非有裝好或有傾印）。ProcDump 自己的結束代碼另外記。
    return { status: m ? (m[1].startsWith('0x') ? parseInt(m[1], 16) : Number(m[1]) >>> 0) : null, procdump: lines, pdExit: r.status, error: r.error };
  }
  try { return cp.spawnSync(exe, ['/S'], { timeout: 5 * 60 * 1000, windowsHide: hide }); } catch (e) { return { status: null, error: e }; }
}
function pdDumpsSince(sinceMs) {
  let files = [];
  try { files = fs.readdirSync(PD_DIR).filter(f => /\.dmp$/i.test(f) && fs.statSync(path.join(PD_DIR, f)).mtimeMs >= sinceMs - 2000); } catch { files = []; }
  return files.map(f => { try { return readMinidump(fs.readFileSync(path.join(PD_DIR, f))); } catch { return null; } });
}
async function oneFreshInstall(ver, hide, tag, rows, how = 'pipe') {
  const a0 = await psJson('avstatus');
  const t0 = Date.now();
  const r = await runInstaller(ver, how, hide);
  const secs = Math.round((Date.now() - t0) / 100) / 10;
  const partial = r.status === 0 ? '' : partialInfo(); // 結束後馬上記，盡量接近當掉那一刻
  // ProcDump：有沒有存到傾印直接看檔案數（讀不懂也算有存到）
  const pd = how === 'procdump' ? pdDumpsSince(t0) : [];
  const pdGot = pd.length > 0;
  // ProcDump 讀不到安裝程式代碼、但沒出錯也沒傾印：用「裝好的資料夾、版本對不對」判斷成功
  const maybeOk = r.status === 0 || (how === 'procdump' && r.status === null && !r.error && !pdGot);
  let dir = ''; for (let k = 0; k < (maybeOk ? 30 : 3); k++) { dir = findInstall(); if (dir) break; await sleep(1000); }
  let v = ''; try { v = dir ? asarInfo(dir).version : ''; } catch { v = ''; }
  const installed = maybeOk && !!dir && v === ver;
  const crashed = !installed; // 沒裝好就收集證據（分類在下面）
  let dumps = crashed ? showDumps(await dumpsSince(path.basename(installerOf(ver)), t0)) : '';
  if (how === 'procdump') dumps = (pdGot ? 'ProcDump 存到 ' + pd.length + ' 份傾印：' + showDumps(pd) : 'ProcDump 沒有存到傾印') + (dumps ? '；系統：' + dumps : '');
  const wer = crashed ? await psJson('werreports', { SINCE_MS: String(t0 - 2000) }) : null;
  const ev = crashed ? await psJson('crashinfo', { SINCE_MS: String(t0 - 2000), INST_NAME: path.basename(installerOf(ver)) }) : null;
  const a1 = await psJson('avstatus');
  const row = { tag, how, version: ver, hide, status: r.error ? '開不起來（' + (r.error.code || 'error') + '）' : r.status, secs, installed, partial: installed ? '' : partial, dumps,
    rtp: a1 ? a1.rtp : null, defenderCpuSecs: a0 && a1 && a0.mpCpu != null && a1.mpCpu != null ? Math.round((a1.mpCpu - a0.mpCpu) * 10) / 10 : null };
  if (crashed) { row.wer = wer ? wer.reports.map(x => x.sig) : '讀不到'; row.events = ev ? ev.matched : '讀不到'; }
  if (r.procdump) { row.procdump = r.procdump; row.procdumpExit = r.pdExit; }
  if (how === 'procdump') row.pdDump = pdGot;
  // 分類：ok＝裝好；crash＝確認當機（結束代碼 0xC0000005，或 ProcDump 存到當機傾印）；other＝其他失敗（逾時、開不起來、別的代碼、版本不對）；unknown＝分不出來
  // 有當機證據優先算當機（就算看起來裝好了）；裝好的照常在下面解除安裝
  row.outcome = (r.status === INSTALLER_CRASH || pdGot) ? 'crash' : installed ? 'ok' : (r.status === null && !r.error) ? 'unknown' : 'other';
  rows.push(row);
  log(tag + ' v' + ver + '［' + how + '］' + (hide ? '（藏視窗）' : '（不藏視窗）') + '：' + (installed ? '裝好' : '沒裝好（代碼 ' + row.status + '；' + row.partial + (dumps ? '；' + dumps : '') + '）') + '，' + secs + ' 秒');
  // 回到沒裝過：有裝好就先正常解除安裝（記結果）；之後還有殘留（例如解除安裝程式自己留在資料夾）再做受保護的清理
  if (installed) { const un = await uninstall(dir); row.uninstall = un.detail; }
  let clean = await machineClean();
  if (clean !== true) { const c = await cleanLeftover(); row.cleanup = c.detail; clean = c.ok ? true : clean; }
  row.restored = clean === true; if (!row.restored) row.restoreDetail = row.cleanup || '讀不到狀態';
  return row;
}
async function installstab() {
  const N = parseRounds();
  const rows = [], save = () => fs.writeFileSync(path.join(OUT_DIR, 'installstab.json'), JSON.stringify(redactDeep(rows), null, 2), 'utf8');
  const dumpCfg = await setupDumps();
  const env0 = await psJson('avstatus');
  await step('env', '雲端機環境（記錄用）', async () => ({ ok: true, detail: showAv(env0) + '；當機傾印設定：' + dumpCfg + '；安裝檔大小：舊版 ' + fs.statSync(installerOf(OLD_VERSION)).size + '、新版 ' + fs.statSync(installerOf(NEW_VERSION)).size + ' 位元組' }));
  if ((await machineClean()) !== true) { await step('clean0', '開始前這台完全沒裝過分潤小幫手', async () => ({ ok: false, detail: '開始前就有安裝或殘留（或讀不到），不做' })); return finish('安裝程式穩定度'); }
  const key = (ver, hide) => ver + (hide ? '-藏視窗' : '-不藏視窗');
  const stat = {};
  let stopped = '';
  outer: for (let i = 1; i <= N; i++) {
    const order = i % 2 ? [OLD_VERSION, NEW_VERSION] : [NEW_VERSION, OLD_VERSION];
    for (const hide of (i % 2 ? [true, false] : [false, true])) for (const ver of order) {
      const row = await oneFreshInstall(ver, hide, '第' + i + '輪', rows); save();
      const st = stat[key(ver, hide)] = stat[key(ver, hide)] || { n: 0, crash: 0, other: 0, secs: [] };
      st.n++; st.secs.push(row.secs); if (!row.installed) { if (row.status === INSTALLER_CRASH) st.crash++; else st.other++; }
      if (!row.restored) { stopped = '第' + i + '輪 v' + ver + ' 之後沒辦法回到沒裝過的樣子（' + (row.restoreDetail || row.uninstall || '') + '），後面不做'; break outer; }
    }
  }
  const show = ver => [true, false].map(h => { const st = stat[key(ver, h)]; return st ? (h ? '藏視窗' : '不藏視窗') + ' ' + st.n + ' 次當掉 ' + st.crash + ' 次' + (st.other ? '、其他失敗 ' + st.other + ' 次' : '') + '（' + Math.min(...st.secs) + '～' + Math.max(...st.secs) + ' 秒）' : ''; }).filter(Boolean).join('；');
  const tot = ver => [true, false].reduce((a, h) => { const st = stat[key(ver, h)]; if (st) { a.n += st.n; a.bad += st.crash + st.other; } return a; }, { n: 0, bad: 0 });
  if (stopped) await step('restore', '每次裝之前都回到沒裝過的樣子', async () => ({ ok: false, detail: stopped }));
  await step('base', '舊版 v' + OLD_VERSION + '（已公開，當基準；記錄用）', async () => ({ ok: true, detail: show(OLD_VERSION) || '沒做到' }));
  await step('new', '新版 v' + NEW_VERSION + ' 每一次全新安裝都第一次就成功（共 ' + N * 2 + ' 次）', async () => { const t = tot(NEW_VERSION); return { ok: t.n === N * 2 && t.bad === 0, detail: show(NEW_VERSION) + '；同一台機器的舊版：' + show(OLD_VERSION) }; });
  save();
  finish('安裝程式穩定度');
}
// ---------- 情境五：全新雲端機第一次安裝（每台只裝一次，最接近「學員新電腦第一次裝」） ----------
async function fresh() {
  const which = process.env.FRESH_VERSION === 'old' ? OLD_VERSION : process.env.FRESH_VERSION === 'new' ? NEW_VERSION : '';
  if (!which) throw new Error('FRESH_VERSION 要是 old 或 new');
  const hide = process.env.FRESH_HIDE !== '0';
  const rows = [];
  const dumpCfg = await setupDumps();
  const env0 = await psJson('avstatus');
  await step('env', '雲端機環境（記錄用）', async () => ({ ok: true, detail: showAv(env0) + '；當機傾印設定：' + dumpCfg }));
  if ((await machineClean()) !== true) { await step('clean0', '開始前這台完全沒裝過分潤小幫手', async () => ({ ok: false, detail: '開始前就有安裝或殘留（或讀不到）' })); return finish('全新機第一次安裝'); }
  const row = await oneFreshInstall(which, hide, '全新機', rows);
  fs.writeFileSync(path.join(OUT_DIR, 'fresh.json'), JSON.stringify(redactDeep(rows), null, 2), 'utf8');
  const detail = '結束代碼 ' + row.status + '、' + row.secs + ' 秒' + (row.installed ? '、裝好了' : '；' + row.partial + (row.dumps ? '；' + row.dumps : '')) + '；防毒即時掃描 ' + (row.rtp === true ? '開' : row.rtp === false ? '關' : '讀不到');
  const isNew = which === NEW_VERSION;
  await step('fresh', (isNew ? '新版' : '舊版（基準，記錄用）') + ' v' + which + ' 在全新雲端機第一次靜默安裝' + (hide ? '（藏視窗）' : '（不藏視窗）') + (isNew ? '就成功' : ''), async () => ({ ok: isNew ? row.installed : true, detail }));
  finish('全新機第一次安裝');
}

// ---------- 情境六：抓安裝程式當機（每台全新雲端機：第一次照舊方式裝 → 同一台換啟動方式再裝 → 掛 ProcDump 裝到抓到傾印） ----------
const HOWS = ['pipe', 'ignore', 'shell'];
async function crashhunt() {
  const which = process.env.CRASH_VERSION === 'old' ? OLD_VERSION : process.env.CRASH_VERSION === 'new' ? NEW_VERSION : '';
  if (!which) throw new Error('CRASH_VERSION 要是 old 或 new');
  const rows = [], save = () => fs.writeFileSync(path.join(OUT_DIR, 'crashhunt.json'), JSON.stringify(redactDeep(rows), null, 2), 'utf8');
  const dumpCfg = await setupDumps();
  const env0 = await psJson('avstatus'), mit = await psJson('mitig');
  await step('env', '雲端機環境（記錄用）', async () => ({ ok: true, detail: showAv(env0) + '；當機傾印設定：' + dumpCfg + '；記憶體防護：' + (mit ? JSON.stringify(mit) : '讀不到') + '；ProcDump：' + (PROCDUMP && fs.existsSync(PROCDUMP) ? '有' : '沒有') }));
  if ((await machineClean()) !== true) { await step('clean0', '開始前這台完全沒裝過分潤小幫手', async () => ({ ok: false, detail: '開始前就有安裝或殘留（或讀不到）' })); return finish('抓安裝程式當機'); }
  const isNew = which === NEW_VERSION;
  const first = await oneFreshInstall(which, false, '全新機第一次', rows, 'pipe'); save();
  await step('first', (isNew ? '新版' : '舊版（基準，記錄用）') + ' v' + which + ' 全新雲端機第一次安裝（不藏視窗）' + (isNew ? '就成功' : ''), async () => ({ ok: isNew ? first.installed : true, detail: '結果 ' + first.outcome + '；結束代碼 ' + first.status + '、' + first.secs + ' 秒' + (first.installed ? '、裝好了' : '；' + first.partial + (first.dumps ? '；' + first.dumps : '')) }));
  // 第一次之後回不到沒裝過，後面一律不做（免得把蓋裝當全新安裝）
  let stopped = first.restored ? '' : '第一次安裝後回不到沒裝過的樣子，後面不做';
  // 同一台換啟動方式各裝 2 次（都不藏視窗），看當機跟啟動方式有沒有關係
  for (let i = 0; i < 2 && !stopped; i++) for (const how of HOWS) {
    const row = await oneFreshInstall(which, false, '再裝', rows, how); save();
    if (!row.restored) { stopped = '回不到沒裝過的樣子，後面不做'; break; }
  }
  // 掛 ProcDump 裝，最多 4 次，抓到傾印就停
  for (let i = 0; i < 4 && !stopped; i++) {
    const row = await oneFreshInstall(which, false, '掛ProcDump', rows, 'procdump'); save();
    if (!row.restored) { stopped = '回不到沒裝過的樣子，後面不做'; break; }
    if (row.pdDump === true) break;
  }
  // 啟動方式比較只算「再裝」和「掛ProcDump」，第一次另外算
  const by = how => { const rs = rows.filter(r => r.how === how && r.tag !== '全新機第一次'); if (!rs.length) return ''; const c = k => rs.filter(r => r.outcome === k).length; return how + ' ' + rs.length + ' 次：成功 ' + c('ok') + '、當機 ' + c('crash') + '、其他失敗 ' + c('other') + '、分不出來 ' + c('unknown'); };
  await step('methods', '換啟動方式再裝（記錄用）', async () => ({ ok: true, detail: [...HOWS, 'procdump'].map(by).filter(Boolean).join('；') + (stopped ? '；' + stopped : '') }));
  const caught = rows.filter(r => r.pdDump === true || /傾印：/.test(r.dumps || '')).map(r => r.dumps);
  const werHit = rows.filter(r => Array.isArray(r.wer) && r.wer.length).map(r => JSON.stringify(r.wer[0]));
  await step('evidence', '當機證據（記錄用）', async () => ({ ok: true, detail: (caught.length ? '傾印：' + caught.slice(0, 2).join('／') : '沒抓到傾印') + '；系統當機報告：' + (werHit.length ? werHit.slice(0, 2).join('／') : '沒有') }));
  save();
  finish('抓安裝程式當機');
}

const cmd = process.argv[2];
if (cmd === 'checkps') { checkps(); return; }
if (OLD_VERSION === NEW_VERSION) { console.error('新舊版本一樣（' + OLD_VERSION + '），新版安裝檔會蓋掉舊版的，測不出東西，不跑。'); process.exit(2); }
const main = { upgrade, autoupdate, quitpaths, installstab, fresh, crashhunt }[cmd];
if (!main) { console.error('用法：node tests/win-realcheck.cjs upgrade|autoupdate|quitpaths|installstab|fresh|crashhunt|verifyfeed <資料夾> <版本>'); process.exit(2); }
if (process.platform !== 'win32') { console.error('這支只能在 Windows 上跑。'); process.exit(2); }
setupDumps().then(() => main()).catch(e => { log('整個實測跑到一半出錯：', e && e.stack || e); checks.push({ id: 'fatal', title: '實測中斷', ok: false, detail: String(e && e.message || e) }); finish(cmd); })
  // 不管還有什麼沒關乾淨（本機更新來源、盯安裝程式的 PowerShell），報告寫完就結束，免得卡到工作流程時限
  .finally(() => setTimeout(() => process.exit(process.exitCode === undefined ? 1 : process.exitCode), 3000));
