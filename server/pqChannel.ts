/**
 * Lado servidor del canal postcuántico (ver src/lib/pqChannel.ts).
 *
 * - Identidad: llave ML-KEM-768 de larga duración. Su parte pública se fija en el build de las apps.
 * - /api/pq/handshake abre un canal; /api/pq/call transporta cualquier llamada de la API sellada.
 * - Con PQ_CHANNEL_REQUIRED=1 el servidor rechaza toda llamada a la API que no venga por el canal.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import { base64ToUint8 } from '../src/lib/pqCrypto.ts';
import {
  ChannelKeys,
  generateServerIdentity,
  HandshakeRequest,
  identityFingerprint,
  messageAad,
  openJson,
  publicKeyFromSecret,
  sealJson,
  SealedMessage,
  serverHandshake,
} from '../src/lib/pqChannel.ts';
import { uint8ToBase64 } from '../src/lib/pqCrypto.ts';
import { dataDir } from './db.ts';

const isProd = process.env.NODE_ENV === 'production';
export const PQ_CHANNEL_REQUIRED = process.env.PQ_CHANNEL_REQUIRED === '1';

function loadIdentity() {
  const env = process.env.SERVER_PQ_KEM_SECRET_B64;
  if (env) {
    const sk = base64ToUint8(env);
    if (sk.length !== 2400) throw new Error('SERVER_PQ_KEM_SECRET_B64 no es una llave secreta ML-KEM-768 válida.');
    return { secretKey: sk, publicKeyB64: uint8ToBase64(publicKeyFromSecret(sk)) };
  }
  if (isProd && PQ_CHANNEL_REQUIRED) {
    throw new Error('Con PQ_CHANNEL_REQUIRED=1 en producción, SERVER_PQ_KEM_SECRET_B64 es obligatoria (generala con scripts/pq-identity.mts).');
  }
  const file = path.join(dataDir, 'server-pq-identity.DEV-ONLY.json');
  let id: { publicKeyB64: string; secretKeyB64: string };
  if (fs.existsSync(file)) {
    id = JSON.parse(fs.readFileSync(file, 'utf8'));
  } else {
    id = generateServerIdentity();
    fs.writeFileSync(file, JSON.stringify(id), { mode: 0o600 });
  }
  return { secretKey: base64ToUint8(id.secretKeyB64), publicKeyB64: id.publicKeyB64 };
}

const identity = loadIdentity();
export const serverIdentity = {
  publicKeyB64: identity.publicKeyB64,
  fingerprint: identityFingerprint(identity.publicKeyB64),
};

interface Channel {
  keys: ChannelKeys;
  lastUsed: number;
  maxSeq: number;
  seen: Set<number>;
}
const channels = new Map<string, Channel>();
const CHANNEL_IDLE_MS = 30 * 60 * 1000;
const MAX_CHANNELS = 20_000;
const SEQ_WINDOW = 256;

function sweep() {
  const now = Date.now();
  for (const [id, c] of channels) if (now - c.lastUsed > CHANNEL_IDLE_MS) channels.delete(id);
  if (channels.size > MAX_CHANNELS) {
    const oldest = [...channels.entries()].sort((a, b) => a[1].lastUsed - b[1].lastUsed);
    for (const [id] of oldest.slice(0, channels.size - MAX_CHANNELS)) channels.delete(id);
  }
}

export function handleHandshake(req: Request, res: Response) {
  sweep();
  try {
    const channelId = crypto.randomBytes(16).toString('hex');
    const { response, keys } = serverHandshake(req.body as HandshakeRequest, identity.secretKey, channelId);
    channels.set(channelId, { keys, lastUsed: Date.now(), maxSeq: 0, seen: new Set() });
    res.json(response);
  } catch {
    res.status(400).json({ error: 'Apretón de manos inválido.' });
  }
}

export function handleIdentity(_req: Request, res: Response) {
  // Solo informativo: la app NUNCA debe confiar en esto, usa la llave fijada en su build.
  res.json({ version: 'qpay-pqc-v1', ...serverIdentity, channelRequired: PQ_CHANNEL_REQUIRED });
}

const EXEMPT = new Set(['/api/pq/handshake', '/api/pq/identity']);

/**
 * Abre /api/pq/call: verifica el sello, reescribe la petición como si hubiera llegado directa
 * (método, ruta, token, cuerpo) y sella la respuesta antes de enviarla.
 */
export async function pqChannelMiddleware(req: Request, res: Response, next: NextFunction) {
  if (req.path === '/api/pq/call' && req.method === 'POST') {
    const { channelId, seq, iv, ct } = (req.body ?? {}) as { channelId?: string; seq?: number; iv?: string; ct?: string };
    const ch = typeof channelId === 'string' ? channels.get(channelId) : undefined;
    if (!ch) {
      res.status(401).json({ code: 'PQ_CHANNEL_UNKNOWN', error: 'Canal desconocido o vencido.' });
      return;
    }
    if (!Number.isSafeInteger(seq) || seq! <= 0 || ch.seen.has(seq!) || seq! <= ch.maxSeq - SEQ_WINDOW) {
      res.status(400).json({ error: 'Secuencia inválida o repetida.' });
      return;
    }
    let inner: { method: string; path: string; token: string | null; body: unknown };
    try {
      inner = await openJson(ch.keys.c2s, messageAad('c2s', channelId!, seq!), { iv, ct } as SealedMessage);
    } catch {
      res.status(400).json({ error: 'Mensaje alterado.' });
      return;
    }
    if (typeof inner.path !== 'string' || !inner.path.startsWith('/api/') || inner.path.startsWith('/api/pq/')) {
      res.status(400).json({ error: 'Ruta inválida.' });
      return;
    }
    if (!['GET', 'POST'].includes(inner.method)) {
      res.status(400).json({ error: 'Método inválido.' });
      return;
    }
    ch.seen.add(seq!);
    ch.maxSeq = Math.max(ch.maxSeq, seq!);
    for (const s of ch.seen) if (s <= ch.maxSeq - SEQ_WINDOW) ch.seen.delete(s);
    ch.lastUsed = Date.now();

    req.method = inner.method;
    req.url = inner.path;
    const q = inner.path.indexOf('?');
    (req as Request & { query: Record<string, string> }).query = Object.fromEntries(new URLSearchParams(q >= 0 ? inner.path.slice(q + 1) : ''));
    req.body = inner.body ?? {};
    delete req.headers.authorization;
    if (inner.token) req.headers.authorization = `Bearer ${inner.token}`;

    const sendJson = res.json.bind(res);
    res.json = ((body: unknown) => {
      const status = res.statusCode;
      sealJson(ch.keys.s2c, messageAad('s2c', channelId!, seq!), { status, body })
        .then((sealed) => {
          res.status(200);
          sendJson(sealed);
        })
        .catch(() => {
          res.status(500);
          sendJson({ error: 'No se pudo sellar la respuesta.' });
        });
      return res;
    }) as Response['json'];
    next();
    return;
  }
  if (PQ_CHANNEL_REQUIRED && req.path.startsWith('/api/') && !EXEMPT.has(req.path)) {
    res.status(426).json({ code: 'PQ_CHANNEL_REQUIRED', error: 'Este servidor solo acepta llamadas por el canal postcuántico.' });
    return;
  }
  next();
}

/** CORS solo para los orígenes de las apps empaquetadas y solo en las rutas del canal. */
const APP_ORIGINS = new Set(
  (process.env.QPAY_APP_ORIGINS || 'app://qpay,https://localhost,capacitor://localhost')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

export function appCors(req: Request, res: Response, next: NextFunction) {
  const origin = req.headers.origin;
  if (origin && APP_ORIGINS.has(origin) && req.path.startsWith('/api/pq/')) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '600');
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
  }
  next();
}
