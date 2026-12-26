#!/usr/bin/env node
/**
 * QuarantineDesk — Trusted Courier Sprite (`qdesk-courier`)
 *
 * Security invariant:
 *   - Holds ONLY the Fly.io Box Connector Gateway URL (zero OAuth tokens on disk or in env).
 *   - NEVER parses untrusted vendor documents or passes untrusted file text to an LLM.
 *   - Streams raw untrusted bytes over Fly's private Service Grant to `qdesk-sandbox/detonate`.
 *   - Accepts ONLY the strict typed JSON verdict and writes sanitized audit receipts back to Box.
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
const MAX_BODY_BYTES = 8 * 1024 * 1024; // 8 MiB

const FOLDER_NAMES = {
  inbox: 'QuarantineDesk-Inbox',
  verified: 'QuarantineDesk-Verified',
  quarantined: 'QuarantineDesk-Quarantined',
};

const recentRuns = [];
let cachedFolders = null;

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
  const url = `${BOX_GATEWAY}${apiPath}`;
  const res = await fetch(url, { ...options, signal: AbortSignal.timeout(20000) });
  return res;
}

async function ensureBoxFolders() {
  if (cachedFolders) return cachedFolders;

  const listRes = await boxFetch('/2.0/folders/0/items?limit=100');
  if (!listRes.ok) {
    const txt = await listRes.text();
    throw new Error(`Box list root failed (${listRes.status}): ${txt.slice(0, 200)}`);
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
      const txt = await createRes.text();
      throw new Error(`Box create folder ${folderName} failed (${createRes.status}): ${txt.slice(0, 200)}`);
    }
    const created = await createRes.json();
    resolved[key] = created.id;
  }

  cachedFolders = resolved;
  return resolved;
}

async function boxUploadFile(folderId, filename, buffer, contentType = 'application/octet-stream') {
  const safeName = sanitizeFilename(filename);
  const boundary = `----QDeskBoundary${crypto.randomBytes(8).toString('hex')}`;
  const attributes = JSON.stringify({ name: safeName, parent: { id: String(folderId) } });

  // Box requires `attributes` part BEFORE `file` part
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
    // Upload new version of existing file if name already exists in folder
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
    const txt = await res.text();
    throw new Error(`Box upload ${safeName} failed (${res.status}): ${txt.slice(0, 200)}`);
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
    const txt = await res.text();
    throw new Error(`Box download ${fileId} failed (${res.status}): ${txt.slice(0, 200)}`);
  }
  const ab = await res.arrayBuffer();
  return Buffer.from(ab);
}

async function boxListFolder(folderId) {
  const res = await boxFetch(`/2.0/folders/${encodeURIComponent(folderId)}/items?limit=25&fields=id,name,size,modified_at,sha1`);
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(`Box list folder ${folderId} failed (${res.status}): ${txt.slice(0, 200)}`);
  }
  const data = await res.json();
  return (data.entries || []).filter((e) => e.type === 'file');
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
    const txt = await res.text();
    throw new Error(`Sandbox detonate failed (${res.status}): ${txt.slice(0, 200)}`);
  }
  const verdict = await res.json();
  // Strict schema verification at Courier boundary
  if (!['APPROVED', 'REVIEW', 'QUARANTINED'].includes(verdict.verdict) || typeof verdict.sha256_packet !== 'string') {
    throw new Error('Sandbox returned unexpected schema; rejecting untrusted payload');
  }
  return verdict;
}

async function processBoxFile({ fileId, filename, bytesOverride = null }) {
  const t0 = Date.now();
  const folders = await ensureBoxFolders();
  const rawBytes = bytesOverride || (await boxDownloadBytes(fileId));
  const courierSha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');

  const verdict = await sendToSandboxDetonate(filename, rawBytes, fileId);
  if (verdict.file_info?.sha256_input !== courierSha256) {
    throw new Error('SHA-256 mismatch between Courier download and Sandbox input');
  }

  const targetFolderKey = verdict.verdict === 'APPROVED' ? 'verified' : 'quarantined';
  const receiptName = `${verdict.verdict.toLowerCase()}-${sanitizeFilename(filename)}.verdict.json`;
  const receiptBuffer = Buffer.from(JSON.stringify(verdict, null, 2), 'utf8');
  const uploadedReceipt = await boxUploadFile(
    folders[targetFolderKey],
    receiptName,
    receiptBuffer,
    'application/json'
  );

  const record = {
    run_id: `qd_${crypto.randomBytes(4).toString('hex')}`,
    box_source_file_id: fileId,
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
  let sandboxError = null;
  try {
    const sr = await fetch(`${SANDBOX_URL}/isolation-proof`, { signal: AbortSignal.timeout(10000) });
    sandboxProof = await sr.json();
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
      untrusted_file_parsing: false,
      llm_invoked: false,
      box_folders: folders,
    },
    sandbox_sprite: sandboxProof || { error: sandboxError },
    private_service_grant: {
      grant_id: 'courier-to-sandbox',
      source: 'qdesk-courier',
      target: 'qdesk-sandbox/detonate',
      internal_endpoint: SANDBOX_URL,
    },
    recent_receipts_count: recentRuns.length,
    recent_hashes: recentRuns.slice(0, 6).map((r) => ({
      run_id: r.run_id,
      filename: r.verdict.file_info.filename,
      verdict: r.verdict.verdict,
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
        'Real Box file upload, download, and JSON audit receipt storage',
      ],
      simulated_components: [
        'Demo mode generates synthetic vendor invoice/pricing/archive files on demand for 1-click judging',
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
        return sendJson(res, 200, { status: 'ok', service: 'qdesk-courier', port: PORT });
      }

      if (req.method === 'GET' && pathname === '/api/proof') {
        const proof = await buildLiveProof();
        return sendJson(res, 200, proof);
      }

      if (req.method === 'GET' && pathname === '/api/runs') {
        return sendJson(res, 200, { runs: recentRuns });
      }

      if (req.method === 'GET' && pathname === '/api/box/inbox') {
        const folders = await ensureBoxFolders();
        const [inbox, verified, quarantined] = await Promise.all([
          boxListFolder(folders.inbox),
          boxListFolder(folders.verified),
          boxListFolder(folders.quarantined),
        ]);
        return sendJson(res, 200, {
          folders,
          counts: { inbox: inbox.length, verified: verified.length, quarantined: quarantined.length },
          inbox,
          verified,
          quarantined,
        });
      }

      if (req.method === 'POST' && pathname === '/api/demo/run') {
        const folders = await ensureBoxFolders();
        const batchTag = new Date().toISOString().replace(/[-:T.Z]/g, '').slice(8, 14);
        const files = generateDemoVendorDrop(batchTag);
        const results = [];

        for (const item of files) {
          const uploaded = await boxUploadFile(folders.inbox, item.filename, item.bytes);
          // Download back through Box Connector Gateway to prove real round-trip
          const record = await processBoxFile({
            fileId: uploaded.id,
            filename: uploaded.name || item.filename,
          });
          record.scenario = item.scenario;
          results.push(record);
        }

        return sendJson(res, 200, { batch_tag: batchTag, folders, results });
      }

      if (req.method === 'POST' && pathname === '/api/scan/box-file') {
        const body = await readJsonBody(req);
        if (!body.file_id || !body.filename) {
          return sendJson(res, 400, { error: 'file_id and filename are required' });
        }
        const record = await processBoxFile({
          fileId: String(body.file_id),
          filename: sanitizeFilename(body.filename),
        });
        return sendJson(res, 200, record);
      }

      if (req.method === 'POST' && pathname === '/api/scan/upload') {
        const body = await readJsonBody(req);
        if (!body.filename || !body.content_base64) {
          return sendJson(res, 400, { error: 'filename and content_base64 are required' });
        }
        const rawBytes = Buffer.from(String(body.content_base64), 'base64');
        if (rawBytes.length === 0 || rawBytes.length > 5 * 1024 * 1024) {
          return sendJson(res, 413, { error: 'File must be between 1 byte and 5 MiB' });
        }
        const folders = await ensureBoxFolders();
        const safeName = sanitizeFilename(body.filename);
        const uploaded = await boxUploadFile(folders.inbox, safeName, rawBytes);
        const record = await processBoxFile({
          fileId: uploaded.id,
          filename: uploaded.name || safeName,
        });
        return sendJson(res, 200, record);
      }

      // Serve static UI (also serve index.html on /proof)
      if (req.method === 'GET') {
        const rel = pathname === '/' || pathname === '/proof' ? 'index.html' : pathname.replace(/^\/+/, '');
        const fullPath = path.resolve(PUBLIC_DIR, rel);
        if (!fullPath.startsWith(PUBLIC_DIR)) {
          return sendJson(res, 403, { error: 'forbidden' });
        }
        try {
          const data = await fs.readFile(fullPath);
          const ext = path.extname(fullPath);
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Content-Length': data.length,
            'X-Content-Type-Options': 'nosniff',
          });
          return res.end(data);
        } catch {
          return sendJson(res, 404, { error: 'not_found' });
        }
      }

      return sendJson(res, 405, { error: 'method_not_allowed' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, { error: err.message || 'internal_error' });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createServer();
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[qdesk-courier] listening on 0.0.0.0:${PORT} -> sandbox ${SANDBOX_URL}`);
  });
}
