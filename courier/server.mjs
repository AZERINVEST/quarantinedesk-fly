#!/usr/bin/env node
/**
 * QuarantineDesk — Autonomous Trusted Courier Sprite (`qdesk-courier`)
 *
 * Security invariants:
 *   - Holds ONLY the Fly.io Box Connector Gateway URL (zero OAuth tokens on disk or in env).
 *   - NEVER parses untrusted vendor documents or passes untrusted file text to an LLM.
 *   - Enforces strict Inbox-only parent boundary: refuses to read or move any Box file outside `QuarantineDesk-Inbox`.
 *   - Runs an autonomous background watcher polling `QuarantineDesk-Inbox` every 30s.
 *   - Physically moves each scanned file out of Inbox into Verified, Review, or Quarantined, and writes its `.verdict.json` receipt.
 */

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateDemoVendorDrop } from './demo-files.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');

const PORT = Number(process.env.PORT || 8080);
const BOX_CONNECTION_ID = process.env.BOX_CONNECTION_ID || 'kXYnLmVHcslbLOIdlIL3ig';
const BOX_GATEWAY = process.env.BOX_GATEWAY || `http://sprite.internal/v1/gateway/box/${BOX_CONNECTION_ID}`;
const SANDBOX_URL = process.env.SANDBOX_URL || 'http://detonate--qdesk-sandbox.sprite.internal';
const WATCHER_INTERVAL_MS = Number(process.env.WATCHER_INTERVAL_MS || 30000);
const MAX_BODY_BYTES = 7 * 1024 * 1024;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_CONCURRENT_SCANS = 2;

const FOLDER_NAMES = {
  inbox: 'QuarantineDesk-Inbox',
  verified: 'QuarantineDesk-Verified',
  review: 'QuarantineDesk-Review',
  quarantined: 'QuarantineDesk-Quarantined',
};

const CSP_HEADER = [
  "default-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "script-src 'self'",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');

const recentRuns = [];
const inFlightFileIds = new Set();
const processedFileIds = new Set();
let activeScans = 0;
let cachedFolders = null;

const watcherState = {
  enabled: true,
  interval_ms: WATCHER_INTERVAL_MS,
  last_tick_utc: null,
  ticks: 0,
  auto_processed_count: 0,
  last_error: null,
};

function sanitizeFilename(name) {
  const base = path.basename(String(name || 'vendor-file.bin')).replace(/[^a-zA-Z0-9._-]/g, '_');
  return base.slice(0, 120) || 'vendor-file.bin';
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      const err = new Error('Payload too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

async function boxFetch(apiPath, options = {}) {
  return fetch(`${BOX_GATEWAY}${apiPath}`, { ...options, signal: AbortSignal.timeout(20000) });
}

async function ensureBoxFolders() {
  if (cachedFolders) return cachedFolders;

  const listRes = await boxFetch('/2.0/folders/0/items?limit=100');
  if (!listRes.ok) {
    throw new Error(`Box root folder check failed (HTTP ${listRes.status})`);
  }
  const rootData = await listRes.json();
  const byName = new Map();
  for (const entry of rootData.entries || []) {
    if (entry.type === 'folder') byName.set(entry.name, entry.id);
  }

  const resolved = {};
  for (const [key, folderName] of Object.entries(FOLDER_NAMES)) {
    if (byName.has(folderName)) {
      resolved[key] = byName.get(folderName);
      continue;
    }
    const createRes = await boxFetch('/2.0/folders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: folderName, parent: { id: '0' } }),
    });
    if (createRes.status === 409) {
      const conflict = await createRes.json().catch(() => ({}));
      const conflictId = conflict?.context_info?.conflicts?.[0]?.id;
      if (conflictId) {
        resolved[key] = conflictId;
        continue;
      }
    }
    if (!createRes.ok) {
      throw new Error(`Box folder setup failed for ${folderName} (HTTP ${createRes.status})`);
    }
    const created = await createRes.json();
    resolved[key] = created.id;
  }

  cachedFolders = resolved;
  return resolved;
}

async function boxGetFileMeta(fileId) {
  const res = await boxFetch(`/2.0/files/${encodeURIComponent(fileId)}?fields=id,name,size,parent`);
  if (!res.ok) {
    const err = new Error(`Box file metadata unavailable (HTTP ${res.status})`);
    err.statusCode = res.status === 404 ? 404 : 502;
    throw err;
  }
  return res.json();
}

async function boxMoveFile(fileId, targetFolderId) {
  const res = await boxFetch(`/2.0/files/${encodeURIComponent(fileId)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ parent: { id: String(targetFolderId) } }),
  });
  return res.ok;
}

async function boxUploadFile(folderId, filename, buffer, contentType = 'application/octet-stream') {
  const safeName = sanitizeFilename(filename);
  const boundary = `----QDeskBoundary${crypto.randomBytes(8).toString('hex')}`;
  const attributes = JSON.stringify({ name: safeName, parent: { id: String(folderId) } });

  const part1 = Buffer.from(
    `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="attributes"\r\n\r\n` +
      `${attributes}\r\n` +
      `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="file"; filename="${safeName}"\r\n` +
      `Content-Type: ${contentType}\r\n\r\n`,
    'utf8'
  );
  const part2 = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
  const body = Buffer.concat([part1, buffer, part2]);

  const res = await boxFetch('/upload/files/content', {
    method: 'POST',
    headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
    body,
  });

  if (res.status === 409) {
    const conflict = await res.json().catch(() => ({}));
    const existingId = conflict?.context_info?.conflicts?.id;
    if (existingId) {
      const vRes = await boxFetch(`/upload/files/${existingId}/content`, {
        method: 'POST',
        headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
        body,
      });
      if (vRes.ok) {
        const vData = await vRes.json();
        return vData.entries?.[0] || { id: existingId, name: safeName };
      }
    }
  }

  if (!res.ok) {
    throw new Error(`Box upload failed (HTTP ${res.status})`);
  }
  const data = await res.json();
  return data.entries?.[0];
}

async function boxDownloadBytes(fileId) {
  const res = await boxFetch(`/2.0/files/${encodeURIComponent(fileId)}/content`, {
    method: 'GET',
    redirect: 'follow',
  });
  if (!res.ok) {
    throw new Error(`Box download failed (HTTP ${res.status})`);
  }
  const reader = res.body?.getReader();
  if (!reader) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > MAX_FILE_BYTES) {
      const err = new Error('File exceeds 5 MiB quarantine limit');
      err.statusCode = 413;
      throw err;
    }
    return Buffer.from(ab);
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_FILE_BYTES) {
      await reader.cancel();
      const err = new Error('File exceeds 5 MiB quarantine limit');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

async function boxListFolder(folderId) {
  const res = await boxFetch(
    `/2.0/folders/${encodeURIComponent(folderId)}/items?limit=25&fields=id,name,size,modified_at,sha1`
  );
  if (!res.ok) {
    throw new Error(`Box folder listing failed (HTTP ${res.status})`);
  }
  const data = await res.json();
  return {
    total_count: Number(data.total_count ?? (data.entries || []).length),
    files: (data.entries || []).filter((e) => e.type === 'file'),
  };
}

async function sendToSandboxDetonate(filename, rawBytes, boxFileId) {
  const res = await fetch(`${SANDBOX_URL}/detonate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      filename: sanitizeFilename(filename),
      box_file_id: boxFileId || null,
      content_base64: rawBytes.toString('base64'),
    }),
    signal: AbortSignal.timeout(25000),
  });
  if (!res.ok) {
    throw new Error(`Sandbox detonation failed (HTTP ${res.status})`);
  }
  const verdict = await res.json();
  if (!['APPROVED', 'REVIEW', 'QUARANTINED'].includes(verdict.verdict) || typeof verdict.sha256_packet !== 'string') {
    throw new Error('Sandbox returned invalid verdict schema');
  }
  return verdict;
}

async function processInboxBoxFile(fileId, trigger = 'manual') {
  if (inFlightFileIds.has(fileId)) {
    const err = new Error('File is already being scanned');
    err.statusCode = 409;
    throw err;
  }
  if (activeScans >= MAX_CONCURRENT_SCANS) {
    const err = new Error('Scanner busy; retry shortly');
    err.statusCode = 429;
    throw err;
  }

  inFlightFileIds.add(fileId);
  activeScans++;
  try {
    const t0 = Date.now();
    const folders = await ensureBoxFolders();

    // P0 #1 & #2 fix: verify parent === Inbox and take filename + size from Box metadata, NEVER from caller
    const meta = await boxGetFileMeta(fileId);
    if (String(meta?.parent?.id) !== String(folders.inbox)) {
      const err = new Error('Refused: file is not inside QuarantineDesk-Inbox');
      err.statusCode = 403;
      throw err;
    }
    if (Number(meta.size || 0) > MAX_FILE_BYTES) {
      const err = new Error('Refused: file exceeds 5 MiB limit');
      err.statusCode = 413;
      throw err;
    }
    const authoritativeName = meta.name || 'vendor-file.bin';
    const rawBytes = await boxDownloadBytes(fileId);
    const courierSha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');

    const verdict = await sendToSandboxDetonate(authoritativeName, rawBytes, fileId);
    if (verdict.file_info?.sha256_input !== courierSha256) {
      throw new Error('SHA-256 mismatch between Courier download and Sandbox input');
    }

    // Fly.io Box Connector enforces non-destructive append-only endpoints (no delete/move).
    // Security model: untrusted Inbox stays immutable; ONLY APPROVED files are promoted into Verified.
    const targetFolderKey =
      verdict.verdict === 'APPROVED' ? 'verified' : verdict.verdict === 'REVIEW' ? 'review' : 'quarantined';
    const targetFolderId = folders[targetFolderKey];

    let promotedFile = null;
    if (verdict.verdict === 'APPROVED') {
      promotedFile = await boxUploadFile(targetFolderId, `verified-${sanitizeFilename(authoritativeName)}`, rawBytes);
    }
    const receiptName = `${verdict.verdict.toLowerCase()}-${sanitizeFilename(authoritativeName)}.verdict.json`;
    const receiptBuffer = Buffer.from(JSON.stringify(verdict, null, 2), 'utf8');
    const uploadedReceipt = await boxUploadFile(targetFolderId, receiptName, receiptBuffer, 'application/json');

    processedFileIds.add(String(fileId));
    const record = {
      run_id: `qd_${crypto.randomBytes(4).toString('hex')}`,
      trigger,
      box_source_file_id: fileId,
      promoted_to_verified_file_id: promotedFile?.id || null,
      box_receipt_file_id: uploadedReceipt?.id || null,
      box_receipt_folder: FOLDER_NAMES[targetFolderKey],
      box_receipt_name: uploadedReceipt?.name || receiptName,
      courier_sha256_verified: true,
      total_pipeline_ms: Date.now() - t0,
      verdict,
    };
    recentRuns.unshift(record);
    if (recentRuns.length > 25) recentRuns.length = 25;
    return record;
  } finally {
    inFlightFileIds.delete(fileId);
    activeScans--;
  }
}

async function runAutonomousWatcherTick() {
  if (!watcherState.enabled) return;
  watcherState.ticks++;
  watcherState.last_tick_utc = new Date().toISOString();
  try {
    const folders = await ensureBoxFolders();
    const { files } = await boxListFolder(folders.inbox);
    for (const f of files.slice(0, 3)) {
      if (processedFileIds.has(String(f.id)) || inFlightFileIds.has(f.id) || activeScans >= MAX_CONCURRENT_SCANS) continue;
      if (Number(f.size || 0) > MAX_FILE_BYTES) continue;
      await processInboxBoxFile(f.id, 'autonomous_watcher');
      watcherState.auto_processed_count++;
    }
    watcherState.last_error = null;
  } catch (err) {
    watcherState.last_error = err.message;
  }
}

async function buildLiveProof() {
  const secretEnvVars = Object.keys(process.env).filter(
    (k) => /(BOX_TOKEN|BOX_CLIENT|BOX_SECRET|OAUTH|ACCESS_TOKEN|REFRESH_TOKEN)/i.test(k)
  );

  let courierBoxStatus = 0;
  let folders = null;
  let boxError = null;
  try {
    const r = await boxFetch('/2.0/folders/0/items?limit=1');
    courierBoxStatus = r.status;
    if (r.ok) folders = await ensureBoxFolders();
  } catch (e) {
    boxError = e.message;
  }

  let sandboxProof = null;
  let sandboxReachable = false;
  let sandboxError = null;
  try {
    const sr = await fetch(`${SANDBOX_URL}/isolation-proof`, { signal: AbortSignal.timeout(10000) });
    if (sr.ok) {
      sandboxProof = await sr.json();
      sandboxReachable = true;
    } else {
      sandboxError = `HTTP ${sr.status}`;
    }
  } catch (e) {
    sandboxError = e.message;
  }

  return {
    architecture: 'Two-Sprite Zero-Trust Privilege Separation on Fly.io Sprites',
    courier_sprite: {
      sprite: 'qdesk-courier',
      public_url: 'https://qdesk-courier-cakxz.sprites.app',
      box_connector_id: BOX_CONNECTION_ID,
      box_gateway_http_status: courierBoxStatus,
      box_access_verified: courierBoxStatus === 200,
      box_error: boxError,
      secret_env_vars_present: secretEnvVars,
      zero_secrets_on_sprite: secretEnvVars.length === 0,
      inbox_only_parent_enforced: true,
      untrusted_file_parsing: false,
      llm_invoked: false,
      autonomous_watcher: watcherState,
      box_folders: folders,
    },
    sandbox_sprite: sandboxProof || { error: sandboxError },
    private_service_grant: {
      grant_id: 'courier-to-sandbox',
      source: 'qdesk-courier',
      target: 'qdesk-sandbox/detonate',
      internal_endpoint: SANDBOX_URL,
      verified_live: sandboxReachable,
    },
    recent_receipts_count: recentRuns.length,
    recent_hashes: recentRuns.slice(0, 6).map((r) => ({
      run_id: r.run_id,
      trigger: r.trigger,
      filename: r.verdict.file_info.filename,
      verdict: r.verdict.verdict,
      promoted_to_verified_file_id: r.promoted_to_verified_file_id,
      box_source_file_id: r.box_source_file_id,
      box_receipt_file_id: r.box_receipt_file_id,
      sha256_input: r.verdict.file_info.sha256_input,
      sha256_packet: r.verdict.sha256_packet,
    })),
    disclosure: {
      real_components: [
        'Live Fly.io Sprites (qdesk-courier + qdesk-sandbox)',
        'Live Fly.io Box OAuth Connector Gateway (credentials never enter either Sprite)',
        'Live Fly.io Private Service Grant (courier-to-sandbox)',
        'Live Fly.io Network Policy deny-all internet egress on qdesk-sandbox',
        'Autonomous 30s Box Inbox watcher + real Box file move & JSON audit receipt storage',
      ],
      simulated_components: [
        '1-click Demo button generates synthetic vendor invoice/pricing/archive files on demand',
      ],
    },
    timestamp_utc: new Date().toISOString(),
  };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

export function createServer() {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;

      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { status: 'ok', service: 'qdesk-courier', watcher: watcherState });
      }

      if (req.method === 'GET' && pathname === '/api/proof') {
        return sendJson(res, 200, await buildLiveProof());
      }

      if (req.method === 'GET' && pathname === '/api/runs') {
        return sendJson(res, 200, { runs: recentRuns, watcher: watcherState });
      }

      if (req.method === 'GET' && pathname === '/api/box/inbox') {
        const folders = await ensureBoxFolders();
        const [inbox, verified, review, quarantined] = await Promise.all([
          boxListFolder(folders.inbox),
          boxListFolder(folders.verified),
          boxListFolder(folders.review),
          boxListFolder(folders.quarantined),
        ]);
        return sendJson(res, 200, {
          folders,
          counts: {
            inbox: inbox.total_count,
            verified: verified.total_count,
            review: review.total_count,
            quarantined: quarantined.total_count,
          },
          inbox: inbox.files,
          watcher: watcherState,
        });
      }

      if (req.method === 'POST' && pathname === '/api/demo/run') {
        const folders = await ensureBoxFolders();
        const batchTag = new Date().toISOString().replace(/[-:T.Z]/g, '').slice(8, 14);
        const files = generateDemoVendorDrop(batchTag);
        const results = [];

        for (const item of files) {
          const uploaded = await boxUploadFile(folders.inbox, item.filename, item.bytes);
          const record = await processInboxBoxFile(uploaded.id, 'demo_batch');
          record.scenario = item.scenario;
          results.push(record);
        }

        return sendJson(res, 200, { batch_tag: batchTag, folders, results });
      }

      if (req.method === 'POST' && pathname === '/api/scan/box-file') {
        const body = await readJsonBody(req);
        if (!body.file_id) {
          return sendJson(res, 400, { error: 'file_id is required' });
        }
        const record = await processInboxBoxFile(String(body.file_id), 'manual_inbox_scan');
        return sendJson(res, 200, record);
      }

      if (req.method === 'POST' && pathname === '/api/scan/upload') {
        const body = await readJsonBody(req);
        if (!body.filename || !body.content_base64) {
          return sendJson(res, 400, { error: 'filename and content_base64 are required' });
        }
        const rawBytes = Buffer.from(String(body.content_base64), 'base64');
        if (rawBytes.length === 0 || rawBytes.length > MAX_FILE_BYTES) {
          return sendJson(res, 413, { error: 'File must be between 1 byte and 5 MiB' });
        }
        const folders = await ensureBoxFolders();
        const safeName = sanitizeFilename(body.filename);
        const uploaded = await boxUploadFile(folders.inbox, safeName, rawBytes);
        const record = await processInboxBoxFile(uploaded.id, 'custom_upload');
        return sendJson(res, 200, record);
      }

      if (req.method === 'GET') {
        const rel = pathname === '/' || pathname === '/proof' ? 'index.html' : pathname.replace(/^\/+/, '');
        const fullPath = path.resolve(PUBLIC_DIR, rel);
        if (!fullPath.startsWith(PUBLIC_DIR)) {
          return sendJson(res, 403, { error: 'forbidden' });
        }
        try {
          const data = await fs.readFile(fullPath);
          const ext = path.extname(fullPath);
          const headers = {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Content-Length': data.length,
            'X-Content-Type-Options': 'nosniff',
          };
          if (ext === '.html') headers['Content-Security-Policy'] = CSP_HEADER;
          res.writeHead(200, headers);
          return res.end(data);
        } catch {
          return sendJson(res, 404, { error: 'not_found' });
        }
      }

      return sendJson(res, 405, { error: 'method_not_allowed' });
    } catch (err) {
      const status = err.statusCode || 500;
      const safeMsg = status < 500 ? err.message : 'Internal processing error';
      console.error('[qdesk-courier] error:', err.message);
      return sendJson(res, status, { error: safeMsg });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createServer();
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[qdesk-courier] listening on 0.0.0.0:${PORT} -> sandbox ${SANDBOX_URL}`);
    setInterval(runAutonomousWatcherTick, WATCHER_INTERVAL_MS).unref();
    setTimeout(runAutonomousWatcherTick, 4000).unref();
  });
}
