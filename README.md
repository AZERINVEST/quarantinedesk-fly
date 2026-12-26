# QuarantineDesk — Vendor Drop

> **Two-Sprite Zero-Trust Vendor Intake & Quarantine Agent for Box on Fly.io Sprites**  
> Built for **Fly.io Hack-mas 2026** (Grand Prize + Box Partner Track)

**Live App:** https://qdesk-courier-cakxz.sprites.app  
**Live Isolation Proof:** https://qdesk-courier-cakxz.sprites.app/proof  
**1-Click Demo:** https://qdesk-courier-cakxz.sprites.app/#DEMO

---

## Why This Exists

Fly.io's own Box Connector warning states the exact real-world security problem:

> *Box requires read and write permission (`root_readwrite`), even for downloads. Allowed Sprites can read files, create folders and upload new files or versions wherever your Box account has permission.*

If a single AI agent opens untrusted vendor PDFs, spreadsheets, or ZIP archives inside a Sprite that holds the Box Connector grant, **one hidden prompt injection, spreadsheet formula, or parser exploit compromises the entire Box drive**.

**QuarantineDesk** eliminates that blast radius with **strict two-Sprite privilege separation**:

```
Box Account (OAuth kept off-VM by Fly.io Gateway)
        │
        ▼  [Connector Policy: name_prefix = "qdesk-courier"]
┌───────────────────────────┐
│  qdesk-courier (Port 8080)│  • Holds Box Connector access (0 tokens in env/disk)
│  Zero untrusted parsing   │  • NEVER reads file text or calls an LLM
│  Public Stripe-Ciro UI    │  • Computes SHA-256 & streams raw bytes
└─────────────┬─────────────┘
              │  Fly Private Service Grant (`courier-to-sandbox`)
              │  http://detonate--qdesk-sandbox.sprite.internal/detonate
              ▼
┌───────────────────────────┐
│  qdesk-sandbox (Port 8081)│  • Box Connector: HTTP 403 DENIED (verified live)
│  Air-gapped Detonator     │  • Internet Egress: BLOCKED by Fly network-policy
│  Deterministic Parsers    │  • Detects polyglots, Zip-Slip, VBA macros,
│  Golden Checkpoint Reset  │    =WEBSERVICE formulas, zero-width prompt injection,
└─────────────┬─────────────┘    +38.5% SKU price spikes & IBAN swaps
              │
              ▼  Strict Typed JSON Verdict (`APPROVED` | `REVIEW` | `QUARANTINED`)
┌───────────────────────────┐
│  Box Receipt Routing      │  • Writes SHA-256 verified `.verdict.json` to
│  via Box Connector        │    `QuarantineDesk-Verified` or `QuarantineDesk-Quarantined`
└───────────────────────────┘
```

## Live Cryptographic & Isolation Proofs (`/proof`)

Visit `/proof` (or `GET /api/proof`) at any time to run a live real-time probe across both Sprites:

1. **Courier Sprite Box Connector:** `HTTP 200` via `http://sprite.internal/v1/gateway/box/...` with **zero Box OAuth tokens** in `process.env` or filesystem.
2. **Sandbox Sprite Box Denial:** live probe from `qdesk-sandbox` returns **`HTTP 403`** (`{"error":"sprite name must start with 'qdesk-courier'"}`).
3. **Sandbox Internet Egress Block:** live probe to `https://example.com/` fails under Fly.io `network-policy` deny-all.
4. **Private Service Grant Mesh:** `courier-to-sandbox` allows only `qdesk-courier` to call `qdesk-sandbox/detonate`.
5. **SHA-256 End-to-End Integrity:** Courier independently hashes the Box download and rejects any Sandbox response whose `sha256_input` disagrees.

## Threat & Business Anomaly Checks (`sandbox/server.py`)

- **Polyglot & Executable Disguise Detection:** compares magic bytes (`%PDF-`, `PK\x03\x04`, `\x7fELF`, `MZ`, `<!doctype html>`) against claimed extensions.
- **ZIP-Slip & Zip-Bomb Guards:** rejects `../`, absolute paths, Windows drive paths, compression ratios `>100x`, and uncompressed totals `>25 MiB`.
- **PDF Active-Content Inspection:** detects `/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/EmbeddedFile` plus text extraction via `pypdf`.
- **XLSX / CSV Macro & Formula Injection:** detects embedded `xl/vbaProject.bin` and dangerous formulas (`=WEBSERVICE`, `=HYPERLINK`, `=CMD`, `=IMPORTXML`, DDE).
- **Prompt-Injection & Zero-Width Steganography:** strips zero-width Unicode (`\u200b-\u200f\ufeff`) and flags instruction overrides & Box exfiltration prompts (`api.box.com/2.0/folders`, `sprite.internal`).
- **PO Price Diff & IBAN Swap Engine:** compares extracted SKUs and IBANs against the approved vendor PO baseline (`>5%` price spike, line math mismatch, unauthorized IBAN swap).

## Local Tests & Deployment

```bash
# Run Courier unit tests locally (Node 20+)
npm run test:courier

# Deploy both Sprites, run Sandbox unit tests, lock network-policy, and verify live /api/proof
chmod +x scripts/deploy.sh && ./scripts/deploy.sh
```

## License

MIT
