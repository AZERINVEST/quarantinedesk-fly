const $ = (sel) => document.querySelector(sel);

let runs = [];
let selectedRunId = null;

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function highlightJson(obj) {
  const json = JSON.stringify(obj, null, 2);
  const escaped = escHtml(json);
  return escaped.replace(
    /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
    (match) => {
      if (match.endsWith(':')) return `<span class="jk">${match}</span>`;
      if (match === '"APPROVED"' || match === '"OK"' || match === '"MATCH"') {
        return `<span class="jverdict-ok">${match}</span>`;
      }
      if (match === '"QUARANTINED"' || match === '"CRITICAL"' || match === '"HIGH"' || match === '"MISMATCH"' || match === '"ANOMALY"') {
        return `<span class="jverdict-bad">${match}</span>`;
      }
      if (match.startsWith('"')) return `<span class="js">${match}</span>`;
      if (/true|false|null/.test(match)) return `<span class="jb">${match}</span>`;
      return `<span class="jn">${match}</span>`;
    }
  );
}

function setBanner(type, text) {
  const el = $('#status-banner');
  el.className = `status-banner ${type}`;
  el.textContent = text;
}

function switchView(view) {
  const isProof = view === 'proof';
  $('#view-desk').classList.toggle('active', !isProof);
  $('#view-proof').classList.toggle('active', isProof);
  $('#tab-desk').classList.toggle('active', !isProof);
  $('#tab-proof').classList.toggle('active', isProof);
  $('#tab-desk').setAttribute('aria-selected', String(!isProof));
  $('#tab-proof').setAttribute('aria-selected', String(isProof));
  if (isProof) loadProof();
}

function selectRun(runId) {
  selectedRunId = runId;
  const run = runs.find((r) => r.run_id === runId);
  renderVerdicts();
  if (!run) return;
  $('#inspector-meta').textContent = `${run.verdict.file_info.filename} · ${run.total_pipeline_ms} ms`;
  $('#json-inspector').innerHTML = `<code>${highlightJson(run)}</code>`;
}

function renderVerdicts() {
  const list = $('#verdicts-list');
  const empty = $('#verdicts-empty');
  if (!runs.length) {
    empty.style.display = 'block';
    list.innerHTML = '';
    return;
  }
  empty.style.display = 'none';
  list.innerHTML = runs
    .map((r) => {
      const v = r.verdict;
      const fi = v.file_info;
      const isSelected = r.run_id === selectedRunId;
      const threatsHtml = (v.threats || []).length
        ? `<ul class="threat-list">${v.threats
            .map((t) => `<li><strong>${escHtml(t.code)}</strong> (${escHtml(t.severity)}): ${escHtml(t.detail)}</li>`)
            .join('')}</ul>`
        : '';
      return `
        <div class="verdict-row ${isSelected ? 'selected' : ''}" data-run-id="${escHtml(r.run_id)}">
          <div class="verdict-top">
            <span class="verdict-file">${escHtml(fi.filename)}</span>
            <span class="status-cell status-${escHtml(v.verdict)}">${escHtml(v.verdict)} · ${v.risk_score}/100</span>
          </div>
          <div class="verdict-meta">
            <span>Box ID: ${escHtml(r.box_source_file_id || 'n/a')}</span>
            <span>Receipt → ${escHtml(r.box_receipt_folder)}</span>
            <span>SHA-256: ${escHtml(fi.sha256_input.slice(0, 12))}…</span>
            <span>Sandbox: ${v.detonation_ms} ms</span>
          </div>
          ${threatsHtml}
        </div>
      `;
    })
    .join('');

  list.querySelectorAll('.verdict-row').forEach((row) => {
    row.addEventListener('click', () => selectRun(row.dataset.runId));
  });
}

async function loadBoxInbox() {
  const panel = $('#box-folders-panel');
  try {
    const res = await fetch('/api/box/inbox');
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    const inboxRows = (data.inbox || [])
      .slice(0, 8)
      .map(
        (f) => `
        <tr>
          <td>${escHtml(f.name)}</td>
          <td>${(Number(f.size || 0) / 1024).toFixed(1)} KB</td>
          <td><button class="btn-subtle scan-existing-btn" data-id="${escHtml(f.id)}" data-name="${escHtml(f.name)}">Detonate</button></td>
        </tr>`
      )
      .join('');

    panel.innerHTML = `
      <div class="box-folder-grid" style="grid-template-columns: repeat(4, minmax(0, 1fr));">
        <div class="box-folder-item">
          <div class="box-folder-name">Inbox (Watched 30s)</div>
          <div class="box-folder-count">${data.counts.inbox}</div>
        </div>
        <div class="box-folder-item">
          <div class="box-folder-name">Verified</div>
          <div class="box-folder-count" style="color: var(--green);">${data.counts.verified}</div>
        </div>
        <div class="box-folder-item">
          <div class="box-folder-name">Review</div>
          <div class="box-folder-count" style="color: var(--amber);">${data.counts.review}</div>
        </div>
        <div class="box-folder-item">
          <div class="box-folder-name">Quarantined</div>
          <div class="box-folder-count" style="color: var(--red);">${data.counts.quarantined}</div>
        </div>
      </div>
      ${
        inboxRows
          ? `<table class="inbox-table"><thead><tr><th>Pending in Box Inbox</th><th>Size</th><th>Action</th></tr></thead><tbody>${inboxRows}</tbody></table>`
          : `<div class="muted">Inbox is clean. Autonomous watcher polls every 30s (ticks: ${data.watcher?.ticks ?? 0}, auto-processed: ${data.watcher?.auto_processed_count ?? 0}). Drop any file in Box or click "Run live vendor drop demo".</div>`
      }
    `;

    panel.querySelectorAll('.scan-existing-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        setBanner('info', `Pulling ${btn.dataset.name} from Box Connector and detonating in qdesk-sandbox...`);
        try {
          const r = await fetch('/api/scan/box-file', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ file_id: btn.dataset.id, filename: btn.dataset.name }),
          });
          const rec = await r.json();
          if (!r.ok) throw new Error(rec.error || `HTTP ${r.status}`);
          runs.unshift(rec);
          selectRun(rec.run_id);
          setBanner('ok', `${rec.verdict.file_info.filename} → ${rec.verdict.verdict} (receipt saved to ${rec.box_receipt_folder}).`);
          loadBoxInbox();
        } catch (err) {
          setBanner('err', `Scan failed: ${err.message}`);
        } finally {
          btn.disabled = false;
        }
      });
    });
  } catch (err) {
    panel.innerHTML = `<div class="muted" style="color: var(--red);">Box Gateway error: ${escHtml(err.message)}</div>`;
  }
}

async function runDemo() {
  const btn = $('#btn-run-demo');
  btn.disabled = true;
  switchView('desk');
  setBanner('info', 'Uploading 3 real vendor files into Box via Connector Gateway and detonating in isolated qdesk-sandbox...');
  try {
    const res = await fetch('/api/demo/run', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    for (const r of [...data.results].reverse()) {
      runs.unshift(r);
    }
    selectRun(data.results[1]?.run_id || data.results[0]?.run_id);
    const approved = data.results.filter((r) => r.verdict.verdict === 'APPROVED').length;
    const quarantined = data.results.filter((r) => r.verdict.verdict === 'QUARANTINED').length;
    setBanner(
      'ok',
      `Batch ${data.batch_tag} complete: ${approved} APPROVED, ${quarantined} QUARANTINED. All SHA-256 receipts written to Box.`
    );
    loadBoxInbox();
  } catch (err) {
    setBanner('err', `Demo failed: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
}

async function handleFileUpload(file) {
  if (!file) return;
  setBanner('info', `Uploading ${file.name} to Box Inbox and detonating in qdesk-sandbox...`);
  try {
    const ab = await file.arrayBuffer();
    const bytes = new Uint8Array(ab);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const b64 = btoa(bin);
    const res = await fetch('/api/scan/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: file.name, content_base64: b64 }),
    });
    const rec = await res.json();
    if (!res.ok) throw new Error(rec.error || `HTTP ${res.status}`);
    runs.unshift(rec);
    selectRun(rec.run_id);
    setBanner('ok', `${rec.verdict.file_info.filename} → ${rec.verdict.verdict} (risk ${rec.verdict.risk_score}/100, receipt saved to Box).`);
    loadBoxInbox();
  } catch (err) {
    setBanner('err', `Upload scan failed: ${err.message}`);
  }
}

async function loadProof() {
  const grid = $('#proof-summary');
  const pre = $('#proof-json');
  grid.innerHTML = '<div class="proof-item"><div class="muted">Probing qdesk-courier and qdesk-sandbox live...</div></div>';
  try {
    const res = await fetch('/api/proof');
    const data = await res.json();
    const c = data.courier_sprite || {};
    const s = data.sandbox_sprite || {};
    const sbBox = s.box_gateway_probe || {};
    const sbNet = s.internet_egress_probe || {};

    grid.innerHTML = `
      <div class="proof-item">
        <h3>Courier Sprite Box Connector</h3>
        <div class="${c.box_access_verified ? 'proof-pass' : 'proof-fail'}">
          ${c.box_access_verified ? 'VERIFIED · HTTP 200 via Gateway' : 'UNAVAILABLE'}
        </div>
        <div class="proof-val">Zero Box OAuth tokens in process.env: ${c.zero_secrets_on_sprite}</div>
      </div>
      <div class="proof-item">
        <h3>Sandbox Sprite Box Denial</h3>
        <div class="${sbBox.denied_as_expected ? 'proof-pass' : 'proof-fail'}">
          ${sbBox.denied_as_expected ? 'VERIFIED · HTTP 403 DENIED' : `STATUS ${sbBox.http_status}`}
        </div>
        <div class="proof-val">${escHtml(sbBox.response || s.error || '')}</div>
      </div>
      <div class="proof-item">
        <h3>Sandbox Internet Egress Policy</h3>
        <div class="${sbNet.blocked_as_expected ? 'proof-pass' : 'proof-fail'}">
          ${sbNet.blocked_as_expected ? 'VERIFIED · EGRESS BLOCKED' : 'EGRESS OPEN'}
        </div>
        <div class="proof-val">${escHtml(sbNet.detail || '')}</div>
      </div>
      <div class="proof-item">
        <h3>Private Service Grant Mesh</h3>
        <div class="${data.private_service_grant?.verified_live ? 'proof-pass' : 'proof-fail'}">
          ${data.private_service_grant?.verified_live ? 'VERIFIED · courier-to-sandbox' : 'UNREACHABLE'}
        </div>
        <div class="proof-val">${escHtml(data.private_service_grant?.internal_endpoint || '')}</div>
      </div>
    `;
    $('#proof-timestamp').textContent = `Probed at ${data.timestamp_utc}`;
    pre.innerHTML = `<code>${highlightJson(data)}</code>`;
  } catch (err) {
    grid.innerHTML = `<div class="proof-item"><div class="proof-fail">Proof probe error: ${escHtml(err.message)}</div></div>`;
  }
}

$('#tab-desk').addEventListener('click', () => switchView('desk'));
$('#tab-proof').addEventListener('click', () => switchView('proof'));
$('#btn-run-demo').addEventListener('click', runDemo);
$('#btn-refresh-box').addEventListener('click', loadBoxInbox);
$('#btn-run-proof').addEventListener('click', loadProof);
$('#file-input').addEventListener('change', (e) => {
  handleFileUpload(e.target.files?.[0]);
  e.target.value = '';
});

// Init
(async () => {
  if (location.pathname === '/proof' || location.hash === '#proof') {
    switchView('proof');
  }
  try {
    const r = await fetch('/api/runs');
    const d = await r.json();
    runs = d.runs || [];
    if (runs.length) selectRun(runs[0].run_id);
  } catch {}
  loadBoxInbox();
  if (location.hash === '#DEMO') {
    runDemo();
  }
})();
