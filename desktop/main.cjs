'use strict';
/**
 * Q-Pay AR para Windows (Electron), endurecida.
 *
 * - El código de la app viaja dentro del ejecutable (asar con integridad verificada por los fuses);
 *   el servidor no puede cambiarlo en cada visita como pasa en la web.
 * - La ventana no tiene Node, corre aislada y en sandbox, y no puede navegar ni abrir otras ventanas.
 * - La red está cerrada: solo se permiten las rutas del canal postcuántico (/api/pq/*) del servidor
 *   del Guardián configurado en el build. La autenticidad del servidor la da la llave ML-KEM fijada,
 *   no TLS.
 */
const { app, BrowserWindow, Menu, protocol, session } = require('electron');
const fs = require('node:fs');
const path = require('node:path');

const SCHEME = 'app';
const HOST = 'qpay';
const APP_ORIGIN = `${SCHEME}://${HOST}`;
const DIST = path.join(__dirname, '..', 'dist-app');
const config = JSON.parse(fs.readFileSync(path.join(__dirname, 'app-config.json'), 'utf8'));
const API_ORIGIN = new URL(config.apiBase).origin;
const SMOKE = process.env.QPAY_DESKTOP_SMOKE === '1';

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:",
  `connect-src ${API_ORIGIN}`,
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "object-src 'none'",
].join('; ');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

protocol.registerSchemesAsPrivileged([
  { scheme: SCHEME, privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } },
]);
app.enableSandbox();
if (!app.requestSingleInstanceLock()) app.quit();

function serveAppFile(request) {
  const url = new URL(request.url);
  if (url.host !== HOST) return new Response('No encontrado', { status: 404 });
  let rel = decodeURIComponent(url.pathname);
  if (rel === '/' || !path.extname(rel)) rel = '/index.html';
  const file = path.normalize(path.join(DIST, rel));
  if (!file.startsWith(DIST + path.sep)) return new Response('Prohibido', { status: 403 });
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) return new Response('No encontrado', { status: 404 });
  return new Response(fs.readFileSync(file), {
    headers: {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Content-Security-Policy': CSP,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
}

function isAllowedRequest(url) {
  return (
    url.startsWith(`${APP_ORIGIN}/`) ||
    url.startsWith(`${API_ORIGIN}/api/pq/`) || // solo el canal postcuántico
    url.startsWith('data:') ||
    url.startsWith('blob:') ||
    (!app.isPackaged && url.startsWith('devtools://'))
  );
}

function hardenSession(ses) {
  ses.setPermissionRequestHandler((_wc, permission, callback) => callback(permission === 'clipboard-sanitized-write'));
  ses.setPermissionCheckHandler((_wc, permission) => permission === 'clipboard-sanitized-write');
  ses.webRequest.onBeforeRequest((details, callback) => {
    const allowed = isAllowedRequest(details.url);
    if (!allowed) console.warn(`[qpay] bloqueado: ${details.url}`);
    callback({ cancel: !allowed });
  });
}

app.on('web-contents-created', (_e, contents) => {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  const blockForeign = (event, url) => {
    if (!url.startsWith(`${APP_ORIGIN}/`)) event.preventDefault();
  };
  contents.on('will-navigate', blockForeign);
  contents.on('will-redirect', blockForeign);
  contents.on('will-attach-webview', (event) => event.preventDefault());
});

async function smokeCheck(win) {
  // Verificación automatizada (sin mostrar la ventana): la app carga, la CSP deja hablar
  // con el servidor del Guardián y bloquea cualquier otro destino.
  const result = await win.webContents.executeJavaScript(`(async () => {
    const out = { title: document.title, rendered: document.body.innerText.length > 200, lang: document.documentElement.lang };
    try {
      const r = await fetch(${JSON.stringify(API_ORIGIN)} + '/api/pq/identity');
      out.guardianReachable = r.ok;
      out.fingerprint = (await r.json()).fingerprint;
    } catch (e) { out.guardianReachable = false; out.guardianError = String(e); }
    try { await fetch('https://example.com/'); out.foreignBlocked = false; } catch { out.foreignBlocked = true; }
    try { await fetch(${JSON.stringify(API_ORIGIN)} + '/api/me'); out.plainApiBlocked = false; } catch { out.plainApiBlocked = true; }
    out.nodeExposed = typeof require !== 'undefined' || typeof process !== 'undefined';
    return out;
  })()`);
  console.log('QPAY_SMOKE ' + JSON.stringify(result));
  app.quit();
}

app.whenReady().then(() => {
  protocol.handle(SCHEME, serveAppFile);
  hardenSession(session.defaultSession);
  if (app.isPackaged) Menu.setApplicationMenu(null);

  const win = new BrowserWindow({
    width: 1320,
    height: 880,
    minWidth: 980,
    minHeight: 640,
    show: false,
    backgroundColor: '#080A0F',
    autoHideMenuBar: true,
    title: 'Q-Pay AR',
    webPreferences: {
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      spellcheck: false,
      navigateOnDragDrop: false,
      devTools: !app.isPackaged,
    },
  });
  // Bloquea capturas y grabaciones de pantalla de la ventana (semilla, montos, QR).
  win.setContentProtection(true);
  win.webContents.on('console-message', (event) => {
    if (SMOKE && event.level === 'error') console.log('QPAY_CONSOLE_ERROR ' + event.message);
  });
  win.once('ready-to-show', () => {
    if (!SMOKE) win.show();
  });
  win.webContents.once('did-finish-load', () => {
    if (SMOKE) setTimeout(() => void smokeCheck(win), 500);
  });
  win.loadURL(`${APP_ORIGIN}/index.html`);
});

app.on('window-all-closed', () => app.quit());
