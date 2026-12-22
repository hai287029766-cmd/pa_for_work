#!/usr/bin/env node
import fs from 'node:fs';
import net from 'node:net';
import dns from 'node:dns';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const TOOL_DIR = path.dirname(__filename);

function parseArgs(argv) {
  const opts = {
    version: false,
    smoke: false,
    url: '',
    profileDir: '',
    snapshotDir: '',
    snapshotName: '',
    stateFile: '',
    qrDir: '',
    screenshot: '',
    pollMs: 2000,
    maxWaitMs: 600_000,
    qrExpireMs: 180_000,
    maxAttempts: 2,
    runtimeDir: '',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--version') opts.version = true;
    else if (arg === '--smoke') opts.smoke = true;
    else if (arg === '--url') opts.url = argv[++i] || '';
    else if (arg === '--profile-dir') opts.profileDir = argv[++i] || '';
    else if (arg === '--snapshot-dir') opts.snapshotDir = argv[++i] || '';
    else if (arg === '--snapshot-name') opts.snapshotName = argv[++i] || '';
    else if (arg === '--state-file') opts.stateFile = argv[++i] || '';
    else if (arg === '--qr-dir') opts.qrDir = argv[++i] || '';
    else if (arg === '--screenshot') opts.screenshot = argv[++i] || '';
    else if (arg === '--poll-ms') opts.pollMs = Math.max(200, Number(argv[++i]) || 2000);
    else if (arg === '--max-wait-ms') opts.maxWaitMs = Math.max(1000, Number(argv[++i]) || 600_000);
    else if (arg === '--qr-expire-ms') opts.qrExpireMs = Math.max(1000, Number(argv[++i]) || 180_000);
    else if (arg === '--max-attempts') opts.maxAttempts = Math.max(1, Number(argv[++i]) || 2);
    else if (arg === '--runtime-dir') opts.runtimeDir = argv[++i] || '';
  }
  return opts;
}

function findNpmBinary() {
  if (process.env.DUDU_NPM_BIN) {
    return process.env.DUDU_NPM_BIN;
  }
  const nodeBinDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeBinDir, 'npm'),
    path.join(os.homedir(), '.local/bin/npm'),
    '/opt/homebrew/bin/npm',
    '/usr/local/bin/npm',
  ];
  for (const cand of candidates) {
    try {
      if (fs.statSync(cand).isFile()) return cand;
    } catch {}
  }
  return 'npm';
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === 'EPERM');
  }
}

async function withFileLock(lockPath, timeoutMs, fn) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
  const deadline = Date.now() + timeoutMs;
  let acquired = false;
  while (Date.now() < deadline) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      try {
        fs.writeSync(fd, JSON.stringify({ pid: process.pid, started_at: Date.now() }));
      } finally {
        fs.closeSync(fd);
      }
      acquired = true;
      break;
    } catch (err) {
      if (!err || err.code !== 'EEXIST') throw err;
      try {
        const stat = fs.statSync(lockPath);
        const ageMs = Date.now() - stat.mtimeMs;
        let holderPid = 0;
        try {
          const meta = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
          holderPid = Number(meta && meta.pid) || 0;
        } catch {}
        if (ageMs > timeoutMs || (holderPid > 1 && !isPidAlive(holderPid)) || (!holderPid && ageMs > 2000)) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch {}
      await sleep(80);
    }
  }
  if (!acquired) {
    throw new Error('等待网页读取器依赖安装锁超时');
  }
  try {
    return await fn();
  } finally {
    try {
      fs.unlinkSync(lockPath);
    } catch {}
  }
}

async function ensureInstalled(runtimeDir, stateFile = '') {
  const forceRuntime = process.env.DUDU_WEB_FORCE_RUNTIME_INSTALL === '1';
  const directEntry = path.join(TOOL_DIR, 'node_modules/playwright-core/index.mjs');
  const directPkg = path.join(TOOL_DIR, 'node_modules/playwright-core/package.json');
  if (!forceRuntime && fs.existsSync(directEntry) && fs.existsSync(directPkg)) {
    return { entry: directEntry, pkg: directPkg };
  }
  const lockRaw = fs.readFileSync(path.join(TOOL_DIR, 'package-lock.json'));
  const lockHash = crypto.createHash('sha256').update(lockRaw).digest('hex').slice(0, 16);
  let targetDir = TOOL_DIR;
  let lockPath = path.join(os.tmpdir(), `dudu-web-reader-tool-${lockHash}.lock`);
  let useRuntimeDir = forceRuntime;
  if (!useRuntimeDir) {
    try {
      fs.accessSync(TOOL_DIR, fs.constants.W_OK);
    } catch {
      useRuntimeDir = true;
    }
  }
  if (useRuntimeDir) {
    const base = runtimeDir || path.join(os.tmpdir(), 'dudu-web-reader-npm');
    fs.mkdirSync(base, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(base, 0o700);
    } catch {}
    targetDir = path.join(base, lockHash);
    lockPath = path.join(base, `${lockHash}.install.lock`);
  }
  const targetEntry = path.join(targetDir, 'node_modules/playwright-core/index.mjs');
  const targetPkg = path.join(targetDir, 'node_modules/playwright-core/package.json');
  if (fs.existsSync(targetEntry) && fs.existsSync(targetPkg)) {
    return { entry: targetEntry, pkg: targetPkg };
  }
  if (stateFile) {
    atomicWriteJson(stateFile, { ok: false, phase: 'installing', pid: process.pid });
  }
  await withFileLock(lockPath, 190_000, async () => {
    if (fs.existsSync(targetEntry) && fs.existsSync(targetPkg)) {
      return;
    }
    if (targetDir !== TOOL_DIR) {
      fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
      fs.chmodSync(targetDir, 0o700);
      for (const file of ['package.json', 'package-lock.json']) {
        const dest = path.join(targetDir, file);
        fs.rmSync(dest, { force: true });
        fs.copyFileSync(path.join(TOOL_DIR, file), dest);
        fs.chmodSync(dest, 0o600);
      }
    }
    const npm = findNpmBinary();
    const pathParts = [path.dirname(process.execPath)];
    if (path.isAbsolute(npm)) {
      if (!pathParts.includes(path.dirname(npm))) pathParts.push(path.dirname(npm));
      try {
        const realNpmDir = path.dirname(fs.realpathSync(npm));
        if (!pathParts.includes(realNpmDir)) pathParts.push(realNpmDir);
      } catch {}
    }
    if (process.env.PATH) pathParts.push(process.env.PATH);
    const childEnv = {
      ...process.env,
      PATH: pathParts.join(path.delimiter),
      PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: '1',
      npm_config_update_notifier: 'false',
    };
    if (childEnv.DUDU_EGRESS_PROXY) {
      if (!childEnv.HTTPS_PROXY) childEnv.HTTPS_PROXY = childEnv.DUDU_EGRESS_PROXY;
      if (!childEnv.HTTP_PROXY) childEnv.HTTP_PROXY = childEnv.DUDU_EGRESS_PROXY;
    }
    try {
      execFileSync(
        npm,
        ['ci', '--prefer-offline', '--omit=dev', '--ignore-scripts', '--no-bin-links', '--no-audit', '--no-fund'],
        {
          cwd: targetDir,
          stdio: 'pipe',
          timeout: 180_000,
          env: childEnv,
        },
      );
    } catch (err) {
      try {
        fs.rmSync(path.join(targetDir, 'node_modules'), { recursive: true, force: true });
      } catch {}
      throw err;
    }
  });
  return { entry: targetEntry, pkg: targetPkg };
}

function forbiddenUserBrowserRoots() {
  const homes = new Set([os.homedir()]);
  try {
    const realHome = os.userInfo().homedir;
    if (realHome) homes.add(realHome);
  } catch {}
  const roots = [];
  for (const h of homes) {
    for (const rel of [
      'Library/Application Support/Google',
      'Library/Application Support/Chromium',
      'Library/Application Support/BraveSoftware',
      'Library/Application Support/Microsoft Edge',
      '.config/google-chrome',
      '.config/chromium',
    ]) {
      const full = path.resolve(h, rel);
      roots.push(full);
      try {
        roots.push(fs.realpathSync(full));
      } catch {}
    }
  }
  return roots;
}

function assertSafeProfileDir(profileDir) {
  if (!profileDir || !path.isAbsolute(profileDir)) {
    throw new Error('profile-dir 必须为绝对路径');
  }
  const normalized = path.resolve(profileDir);
  const forbidden = forbiddenUserBrowserRoots();
  for (const bad of forbidden) {
    if (normalized === bad || normalized.startsWith(bad + path.sep)) {
      throw new Error('禁止读取或使用用户自己的浏览器配置目录');
    }
  }
  fs.mkdirSync(normalized, { recursive: true, mode: 0o700 });
  fs.chmodSync(normalized, 0o700);
  const real = fs.realpathSync(normalized);
  for (const bad of forbidden) {
    if (real === bad || real.startsWith(bad + path.sep)) {
      throw new Error('禁止通过符号链接指向用户自己的浏览器配置目录');
    }
  }
  return real;
}

function atomicWriteJson(filePath, data) {
  if (!filePath) return;
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function isFeishuHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return (
    h === 'feishu.cn' ||
    h === 'larksuite.com' ||
    h === 'larkoffice.com' ||
    h.endsWith('.feishu.cn') ||
    h.endsWith('.larksuite.com') ||
    h.endsWith('.larkoffice.com')
  );
}

function isFeishuLoginOrAuthUrl(currentUrl, targetUrl, title = '') {
  if (!currentUrl) return false;
  let cur;
  let target;
  try {
    cur = new URL(currentUrl);
    target = new URL(targetUrl);
  } catch {
    return false;
  }
  const curHost = cur.hostname.toLowerCase();
  const targetHost = target.hostname.toLowerCase();
  if (isFeishuHost(curHost) && !isFeishuHost(targetHost)) {
    return true;
  }
  if (/^(accounts|passport|login|sso)\.(feishu\.cn|larksuite\.com|larkoffice\.com)$/i.test(curHost)) {
    return true;
  }
  if (isFeishuHost(curHost) && /\/(open-apis\/authen|accounts\/page\/login|oauth|sso|login)/i.test(cur.pathname)) {
    return true;
  }
  if (!isFeishuHost(targetHost) && /^(飞书|Lark)\s*[-—·]\s*(登录|Login)/i.test(String(title || '').trim())) {
    return true;
  }
  return false;
}

function isGenericSignInPage(currentUrl, targetUrl, title = '') {
  try {
    const cur = new URL(currentUrl);
    const tgt = new URL(targetUrl);
    if (/(login|sign_in|signin|auth)/i.test(tgt.pathname)) return false;
    if (/\/users\/sign_in\b/i.test(cur.pathname)) return true;
    if (/^sign in\b/i.test(String(title || '').trim())) return true;
  } catch {}
  return false;
}

async function waitForPageSettle(page) {
  await page
    .waitForURL(u => !/\/(auth|oauth|sso)\/callback/i.test(u.pathname), { timeout: 6000 })
    .catch(() => {});
  await page.waitForLoadState('domcontentloaded', { timeout: 10_000 }).catch(() => {});
  await sleep(1200);
  await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => {});
}

async function sleep(ms) {
  await new Promise(resolve => setTimeout(resolve, ms));
}

async function ensureQrTabIfNeeded(page) {
  const qrSelectors = [
    'canvas',
    '[class*="qr_code" i] img',
    '[class*="qrcode" i] img',
    '[class*="qr-code" i] img',
    'img[src*="qrcode" i]',
  ];
  for (const sel of qrSelectors) {
    const loc = page.locator(sel).first();
    if (await loc.count().catch(() => 0)) {
      const box = await loc.boundingBox().catch(() => null);
      if (box && box.width >= 80 && box.height >= 80) return;
    }
  }
  const switchers = [
    '[data-test*="qr" i]',
    '[data-testid*="qr" i]',
    '[class*="switch"][class*="qr" i]',
    'text=扫码登录',
  ];
  for (const sel of switchers) {
    const btn = page.locator(sel).first();
    if (await btn.isVisible().catch(() => false)) {
      await btn.click({ timeout: 1500 }).catch(() => {});
      await sleep(800);
      return;
    }
  }
}

async function captureQrOrPage(page, outPath, { switchTab = true } = {}) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  if (switchTab) {
    await ensureQrTabIfNeeded(page);
  }
  const candidates = [
    '[class*="qr_code" i]',
    '[class*="qrcode" i]',
    '[class*="qr-code" i]',
    '[data-test*="qr" i]',
    'canvas',
    'img[src*="qr" i]',
  ];
  const vp = page.viewportSize() || { width: 1280, height: 900 };
  for (const sel of candidates) {
    const loc = page.locator(sel).first();
    const count = await loc.count().catch(() => 0);
    if (!count) continue;
    const box = await loc.boundingBox().catch(() => null);
    if (box && box.width >= 90 && box.height >= 90 && box.width <= 640 && box.height <= 640) {
      const pad = 20;
      const x = Math.max(0, Math.floor(box.x - pad));
      const y = Math.max(0, Math.floor(box.y - pad));
      const width = Math.min(vp.width - x, Math.ceil(box.width + pad * 2));
      const height = Math.min(vp.height - y, Math.ceil(box.height + pad * 2));
      if (width >= 90 && height >= 90) {
        try {
          await page.screenshot({ path: outPath, clip: { x, y, width, height } });
          fs.chmodSync(outPath, 0o600);
          return 'qr_clip';
        } catch {}
      }
    }
  }
  await page.screenshot({ path: outPath, fullPage: false });
  fs.chmodSync(outPath, 0o600);
  return 'full_page';
}

async function tryClickAuthorize(page) {
  const url = page.url();
  if (!isFeishuHost(new URL(url).hostname)) return false;
  const clicked = await page
    .evaluate(() => {
      const allowRe = /^(确认授权|同意并授权|授权|允许|Authorize|Allow)$/i;
      const bodyText = (document.body && document.body.innerText) || '';
      if (!/授权|权限|访问|登录|Authoriz|Allow|permission/i.test(bodyText)) return false;
      const nodes = Array.from(
        document.querySelectorAll('button, [role="button"], input[type="submit"], a[class*="btn" i]'),
      );
      for (const el of nodes) {
        if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const rect = el.getBoundingClientRect();
        if (rect.width < 20 || rect.height < 16) continue;
        const label = (el.innerText || el.value || el.textContent || '').trim();
        if (allowRe.test(label)) {
          el.click();
          return true;
        }
      }
      return false;
    })
    .catch(() => false);
  return Boolean(clicked);
}

async function checkQrExpired(page) {
  return page
    .evaluate(() => {
      const text = (document.body && document.body.innerText) || '';
      return /二维码(已)?(失效|过期)|点击刷新|请刷新二维码|QR\s*code\s*(has\s*)?expired/i.test(text);
    })
    .catch(() => false);
}

async function refreshQr(page) {
  const refreshed = await page
    .evaluate(() => {
      const refreshRe = /刷新|重试|重新获取|点击刷新|二维码(已)?(失效|过期)|Refresh|Retry/i;
      const nodes = Array.from(
        document.querySelectorAll(
          '[class*="refresh" i], [class*="expired" i], [class*="mask" i], button, [role="button"], a',
        ),
      );
      for (const el of nodes) {
        const rect = el.getBoundingClientRect();
        if (rect.width < 16 || rect.height < 16) continue;
        const label = (el.innerText || el.textContent || '').trim();
        if (label && label.length <= 40 && refreshRe.test(label)) {
          el.click();
          return true;
        }
      }
      return false;
    })
    .catch(() => false);
  if (!refreshed) {
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 25_000 }).catch(() => {});
  }
  await sleep(1200);
}

async function settleAndExtract(context, page, targetUrl, profileDir, snapshotDir, snapshotName) {
  await page
    .waitForURL(u => !/\/(auth|oauth|sso)\/callback/i.test(u.pathname), { timeout: 6000 })
    .catch(() => {});
  await page.waitForLoadState('domcontentloaded', { timeout: 10_000 }).catch(() => {});
  await page.waitForLoadState('networkidle', { timeout: 3500 }).catch(() => {});

  const finalUrl = page.url();
  const title = (await page.title().catch(() => '')) || '';
  const content =
    (await page
      .evaluate(() => (document.body ? document.body.innerText || document.body.textContent || '' : ''))
      .catch(() => '')) || '';
  const html = (await page.content().catch(() => '')) || '';

  fs.mkdirSync(snapshotDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(snapshotDir, 0o700);
  } catch {}
  const baseName =
    snapshotName ||
    `page-${crypto.createHash('sha256').update(`${targetUrl}:${Date.now()}`).digest('hex').slice(0, 16)}`;
  const htmlPath = path.join(snapshotDir, `${baseName}.html`);
  const pdfPath = path.join(snapshotDir, `${baseName}.pdf`);

  fs.writeFileSync(htmlPath, html, { encoding: 'utf8', mode: 0o600 });
  fs.chmodSync(htmlPath, 0o600);

  let finalPdfPath = '';
  const pdfTimeoutMs = Math.max(500, Number(process.env.DUDU_WEB_PDF_TIMEOUT_MS) || 15_000);
  let pdfTimer = null;
  try {
    await Promise.race([
      page.pdf({ path: pdfPath, format: 'A4', printBackground: true }),
      new Promise((_, reject) => {
        pdfTimer = setTimeout(() => reject(new Error('pdf_render_timeout')), pdfTimeoutMs);
      }),
    ]);
    if (fs.existsSync(pdfPath)) {
      fs.chmodSync(pdfPath, 0o600);
      finalPdfPath = pdfPath;
    }
  } catch {
    try {
      fs.unlinkSync(pdfPath);
    } catch {}
    finalPdfPath = '';
  } finally {
    if (pdfTimer) clearTimeout(pdfTimer);
  }

  const storageFile = path.join(profileDir, 'storage-state.json');
  await context.storageState({ path: storageFile }).catch(() => {});
  if (fs.existsSync(storageFile)) {
    fs.chmodSync(storageFile, 0o600);
  }

  return {
    url: targetUrl,
    final_url: finalUrl,
    title,
    content,
    html_path: htmlPath,
    pdf_path: finalPdfPath,
  };
}

let activeContext = null;
let closingPromise = null;
let terminating = false;

async function closeContext() {
  if (closingPromise) {
    await closingPromise;
    return;
  }
  const ctx = activeContext;
  if (!ctx) return;
  activeContext = null;
  closingPromise = Promise.resolve()
    .then(() => ctx.close())
    .catch(() => {});
  await closingPromise;
}

function installSignalHandlers() {
  let handled = false;
  const onSignal = () => {
    if (handled) return;
    handled = true;
    terminating = true;
    closeContext().finally(() => {
      process.exit(0);
    });
  };
  process.on('SIGTERM', onSignal);
  process.on('SIGINT', onSignal);
}

function _checkIpv4Octets(a, b, allowPrivate, c = 0) {
  if (
    a === 127 || a === 0 || (a === 169 && b === 254) || a >= 224 ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  ) return true;
  if (!allowPrivate) {
    if (
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 198 && (b === 18 || b === 19))
    ) {
      return true;
    }
  }
  return false;
}

function _expandIpv6Words(ip) {
  let work = ip;
  const lastColon = work.lastIndexOf(':');
  if (lastColon !== -1 && work.slice(lastColon + 1).includes('.')) {
    const v4Parts = work.slice(lastColon + 1).split('.').map(n => Number(n));
    if (v4Parts.length !== 4 || v4Parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const w6 = ((v4Parts[0] << 8) | v4Parts[1]).toString(16);
    const w7 = ((v4Parts[2] << 8) | v4Parts[3]).toString(16);
    work = `${work.slice(0, lastColon)}:${w6}:${w7}`;
  }
  const halves = work.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (fill < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const tokens = [...left, ...Array(fill).fill('0'), ...right];
  if (tokens.length !== 8) return null;
  const words = tokens.map(t => parseInt(t, 16));
  if (words.some(n => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return words;
}

function isForbiddenIp(rawIp, { allowPrivate = false } = {}) {
  const clean = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%', 1)[0];
  const ver = net.isIP(clean);
  if (ver === 4) {
    const parts = clean.split('.').map(n => Number(n));
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    return _checkIpv4Octets(parts[0], parts[1], allowPrivate, parts[2]);
  }
  if (ver === 6) {
    const w = _expandIpv6Words(clean);
    if (!w) return true;
    if (w.every(x => x === 0)) return true;
    if (w.slice(0, 7).every(x => x === 0) && w[7] === 1) return true;
    if (
      w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 &&
      (w[5] === 0xffff || (w[5] === 0 && (w[6] !== 0 || w[7] > 1)))
    ) {
      return _checkIpv4Octets((w[6] >> 8) & 0xff, w[6] & 0xff, allowPrivate, (w[7] >> 8) & 0xff);
    }
    if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) {
      return _checkIpv4Octets((w[6] >> 8) & 0xff, w[6] & 0xff, allowPrivate, (w[7] >> 8) & 0xff);
    }
    if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0x0001) return true;
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
    if (w[0] === 0x2002) {
      return _checkIpv4Octets((w[1] >> 8) & 0xff, w[1] & 0xff, allowPrivate, (w[2] >> 8) & 0xff);
    }
    if ((w[0] & 0xffc0) === 0xfe80 || (w[0] & 0xffc0) === 0xfec0) return true;
    if ((w[0] & 0xff00) === 0xff00) return true;
    if (!allowPrivate) {
      if ((w[0] & 0xfe00) === 0xfc00) return true;
      if (w[0] === 0x2001 && (w[1] === 0x0db8 || w[1] === 0x0000)) return true;
    }
    return false;
  }
  return true;
}

const _DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const _NUMERIC_LABEL_RE = /^(?:0x[0-9a-f]+|[0-9]+)$/;
const _FORBIDDEN_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function isForbiddenHost(rawUrl, { allowPrivate = false } = {}) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return true;
  }
  const proto = u.protocol.toLowerCase();
  if (proto === 'data:' || proto === 'blob:' || proto === 'about:') return false;
  if (proto !== 'http:' && proto !== 'https:') return true;
  if (u.username || u.password) return true;
  const host = (u.hostname || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (_FORBIDDEN_HOSTS.has(host) || host.endsWith('.localhost') || host.endsWith('.local')) {
    return true;
  }
  if (net.isIP(host)) {
    return isForbiddenIp(host, { allowPrivate });
  }
  if (!host.includes('.')) return true;
  const labels = host.split('.');
  if (labels.some(lb => !lb || !_DOMAIN_LABEL_RE.test(lb))) return true;
  if (labels.every(lb => _NUMERIC_LABEL_RE.test(lb))) return true;
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !/[a-z]/.test(tld)) return true;
  return false;
}

const _dnsCheckCache = new Map();
const _DNS_CACHE_TTL_MS = 5000;
async function isDnsForbidden(host, { allowPrivate = false } = {}) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (net.isIP(h)) return isForbiddenIp(h, { allowPrivate });
  const cacheKey = `${h}|${allowPrivate ? 1 : 0}`;
  const cached = _dnsCheckCache.get(cacheKey);
  if (cached && cached.exp > Date.now()) return cached.blocked;
  let blocked = true;
  try {
    const addrs = await dns.promises.lookup(h, { all: true, verbatim: true });
    blocked = !addrs.length || addrs.some(entry => isForbiddenIp(entry.address, { allowPrivate }));
  } catch {
    blocked = true;
  }
  _dnsCheckCache.set(cacheKey, { blocked, exp: Date.now() + _DNS_CACHE_TTL_MS });
  return blocked;
}

function hostMatchesAllowlist(host, domains) {
  if (!domains.length) return true;
  const h = (host || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  return domains.some(raw => {
    const d = raw.toLowerCase().trim().replace(/\.$/, '');
    if (!d) return false;
    if (d.startsWith('*.')) {
      const base = d.slice(2);
      return Boolean(base && (h === base || h.endsWith(`.${base}`)));
    }
    if (d.startsWith('.')) {
      const base = d.slice(1);
      return Boolean(base && (h === base || h.endsWith(`.${base}`)));
    }
    return h === d;
  });
}

async function main() {
  installSignalHandlers();
  const opts = parseArgs(process.argv.slice(2));
  if (opts.version) {
    const installed = await ensureInstalled(opts.runtimeDir, opts.stateFile);
    const pkg = JSON.parse(fs.readFileSync(installed.pkg, 'utf8'));
    process.stdout.write(JSON.stringify({ ok: true, playwright_core: pkg.version }) + '\n');
    return;
  }

  if (!opts.url || !/^https?:\/\//i.test(opts.url)) {
    throw new Error('只支持 http:// 或 https:// 网页链接');
  }
  const safeProfile = assertSafeProfileDir(opts.profileDir);
  const installed = await ensureInstalled(opts.runtimeDir, opts.stateFile);
  const { chromium } = await import(pathToFileURL(installed.entry).href);

  const context = await chromium.launchPersistentContext(safeProfile, {
    channel: 'chrome',
    headless: true,
    viewport: { width: 1280, height: 900 },
    acceptDownloads: false,
    args: [
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-sync',
      '--disable-extensions',
      '--disable-background-networking',
    ],
  });
  activeContext = context;
  const allowedDomains = String(process.env.DUDU_WEB_ALLOWED_DOMAINS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const allowPrivate = process.env.DUDU_WEB_ALLOW_PRIVATE === '1';
  await context.route('**/*', async route => {
    const req = route.request();
    const reqUrl = req.url();
    if (isForbiddenHost(reqUrl, { allowPrivate })) {
      return route.abort('blockedbyclient');
    }
    if (/^https?:/i.test(reqUrl)) {
      let navHost = '';
      try {
        navHost = new URL(reqUrl).hostname;
      } catch {
        return route.abort('blockedbyclient');
      }
      if (allowedDomains.length && req.isNavigationRequest() && !hostMatchesAllowlist(navHost, allowedDomains)) {
        return route.abort('blockedbyclient');
      }
      if (await isDnsForbidden(navHost, { allowPrivate })) {
        return route.abort('blockedbyclient');
      }
    }
    return route.continue();
  });

  try {
    const page = context.pages()[0] || (await context.newPage());
    await page.goto(opts.url, { waitUntil: 'domcontentloaded', timeout: 30_000 });
    await waitForPageSettle(page);

    if (opts.smoke) {
      const outShot = path.resolve(opts.screenshot || path.join(os.tmpdir(), 'dudu-web-smoke.png'));
      const shotKind = await captureQrOrPage(page, outShot, { switchTab: false });
      const title = await page.title().catch(() => '');
      const summary = {
        ok: true,
        mode: 'smoke',
        url: opts.url,
        final_url: page.url(),
        title,
        login_required: isFeishuLoginOrAuthUrl(page.url(), opts.url, title),
        screenshot: outShot,
        screenshot_kind: shotKind,
      };
      await closeContext();
      process.stdout.write(JSON.stringify(summary) + '\n');
      return;
    }

    let curTitle = await page.title().catch(() => '');
    if (isFeishuLoginOrAuthUrl(page.url(), opts.url, curTitle)) {
      if (await tryClickAuthorize(page)) {
        await page
          .waitForURL(u => !isFeishuLoginOrAuthUrl(u.toString(), opts.url), { timeout: 6000 })
          .catch(() => {});
        await waitForPageSettle(page);
        curTitle = await page.title().catch(() => '');
      }
    }

    if (!isFeishuLoginOrAuthUrl(page.url(), opts.url, curTitle)) {
      if (isGenericSignInPage(page.url(), opts.url, curTitle)) {
        await closeContext();
        if (terminating) return;
        const errPayload = {
          ok: false,
          phase: 'login_blocked',
          blocker: 'password_login_required',
          url: opts.url,
          final_url: page.url(),
          title: curTitle,
          error: '目标站点需要账号密码登录（GitLab MR 或仓库文件请改用 dudu tool gitlab-read --url "<链接>" 免扫码读取）',
        };
        atomicWriteJson(opts.stateFile, errPayload);
        process.stdout.write(JSON.stringify(errPayload) + '\n');
        return;
      }
      atomicWriteJson(opts.stateFile, {
        ok: false,
        phase: 'extracting',
        url: opts.url,
        final_url: page.url(),
        pid: process.pid,
      });
      const extracted = await settleAndExtract(
        context,
        page,
        opts.url,
        safeProfile,
        opts.snapshotDir,
        opts.snapshotName,
      );
      const lateFeishuLogin = isFeishuLoginOrAuthUrl(extracted.final_url, opts.url, extracted.title);
      const lateGenericLogin = !lateFeishuLogin && isGenericSignInPage(extracted.final_url, opts.url, extracted.title);
      if (lateGenericLogin) {
        await closeContext();
        if (terminating) return;
        const errPayload = {
          ok: false,
          phase: 'login_blocked',
          blocker: 'password_login_required',
          url: opts.url,
          final_url: extracted.final_url,
          title: extracted.title,
          error: '目标站点需要账号密码登录（GitLab MR 或仓库文件请改用 dudu tool gitlab-read --url "<链接>" 免扫码读取）',
        };
        atomicWriteJson(opts.stateFile, errPayload);
        process.stdout.write(JSON.stringify(errPayload) + '\n');
        return;
      }
      if (!lateFeishuLogin) {
        await closeContext();
        if (terminating) return;
        const result = { ok: true, phase: 'readable', pid: process.pid, ...extracted };
        atomicWriteJson(opts.stateFile, result);
        process.stdout.write(JSON.stringify(result) + '\n');
        return;
      }
    }

    const qrRoot = opts.qrDir || path.dirname(opts.stateFile || safeProfile);
    fs.mkdirSync(qrRoot, { recursive: true, mode: 0o700 });
    let attempt = 1;
    let qrPath = path.join(qrRoot, `qr-${attempt}.png`);
    await captureQrOrPage(page, qrPath, { switchTab: true });
    const startedAt = Date.now();
    let attemptStartedAt = startedAt;
    atomicWriteJson(opts.stateFile, {
      ok: false,
      phase: 'waiting_qr',
      blocker: 'web_login_required',
      url: opts.url,
      login_url: page.url(),
      attempt,
      max_attempts: opts.maxAttempts,
      qr_path: qrPath,
      pid: process.pid,
      started_at: startedAt,
    });

    while (!terminating && Date.now() - startedAt < opts.maxWaitMs) {
      await sleep(opts.pollMs);
      if (terminating) return;
      const curUrl = page.url();
      if (!isFeishuLoginOrAuthUrl(curUrl, opts.url)) {
        atomicWriteJson(opts.stateFile, {
          ok: false,
          phase: 'extracting',
          url: opts.url,
          final_url: curUrl,
          attempt,
          pid: process.pid,
        });
        const extracted = await settleAndExtract(
          context,
          page,
          opts.url,
          safeProfile,
          opts.snapshotDir,
          opts.snapshotName,
        );
        await closeContext();
        if (terminating) return;
        atomicWriteJson(opts.stateFile, {
          ok: true,
          phase: 'authorized',
          attempt,
          pid: process.pid,
          ...extracted,
        });
        return;
      }

      if (await tryClickAuthorize(page)) {
        continue;
      }

      const qrExpired =
        (await checkQrExpired(page)) || Date.now() - attemptStartedAt >= opts.qrExpireMs;
      if (qrExpired) {
        if (attempt < opts.maxAttempts) {
          await refreshQr(page);
          attempt += 1;
          attemptStartedAt = Date.now();
          qrPath = path.join(qrRoot, `qr-${attempt}.png`);
          await captureQrOrPage(page, qrPath, { switchTab: true });
          atomicWriteJson(opts.stateFile, {
            ok: false,
            phase: 'waiting_qr',
            blocker: 'web_login_required',
            url: opts.url,
            login_url: page.url(),
            attempt,
            max_attempts: opts.maxAttempts,
            qr_path: qrPath,
            pid: process.pid,
            started_at: startedAt,
          });
        } else {
          await closeContext();
          if (terminating) return;
          atomicWriteJson(opts.stateFile, {
            ok: false,
            phase: 'expired',
            blocker: 'web_login_required',
            url: opts.url,
            attempt,
            max_attempts: opts.maxAttempts,
            pid: process.pid,
          });
          return;
        }
      }
    }

    await closeContext();
    if (terminating) return;
    atomicWriteJson(opts.stateFile, {
      ok: false,
      phase: 'timed_out',
      blocker: 'web_login_required',
      url: opts.url,
      attempt,
      max_attempts: opts.maxAttempts,
      pid: process.pid,
    });
  } finally {
    await closeContext();
  }
}

main().catch(async err => {
  await closeContext();
  if (terminating) return;
  const opts = parseArgs(process.argv.slice(2));
  const payload = {
    ok: false,
    phase: 'failed',
    error: String((err && err.message) || err || 'web_reader_failed').slice(0, 300),
  };
  try {
    atomicWriteJson(opts.stateFile, payload);
  } catch {}
  process.stderr.write(payload.error + '\n');
  process.exit(1);
});
