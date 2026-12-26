#!/usr/bin/env python3
"""
QuarantineDesk — Isolated Detonation Sandbox (`qdesk-sandbox`)

Runs inside an air-gapped Fly.io Sprite with:
  1. ZERO Box Connector grant (Fly Gateway enforces HTTP 403)
  2. ZERO internet egress (Fly network-policy deny-all)
  3. Bounded, deterministic parsing of untrusted vendor files (PDF, XLSX, CSV, ZIP, TXT/JSON)

Never holds credentials. Never calls an LLM. Emits only a strict typed JSON verdict.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import http.server
import io
import json
import os
import re
import socket
import socketserver
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from typing import Any

from openpyxl import load_workbook
from pypdf import PdfReader

PORT = int(os.environ.get("SANDBOX_PORT", "8081"))
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
MAX_UNZIPPED_BYTES = 25 * 1024 * 1024  # 25 MiB zip-bomb guard
MAX_ZIP_RATIO = 100.0
BOX_GATEWAY_PROBE = os.environ.get(
    "BOX_GATEWAY_PROBE",
    "http://sprite.internal/v1/gateway/box/kXYnLmVHcslbLOIdlIL3ig/2.0/folders/0/items?limit=1",
)

# Approved Q4 Vendor PO Baseline (used for invoice anomaly & IBAN swap detection)
DEFAULT_PO_BASELINE: dict[str, Any] = {
    "approved_vendor": "Nordic Cloud Hardware GmbH",
    "approved_iban": "DE89370400440532013000",
    "max_variance_pct": 5.0,
    "skus": {
        "SKU-SRV-4U": {"name": "4U Rack Compute Chassis", "unit_price": 1200.00},
        "SKU-NVME-8T": {"name": "Enterprise NVMe 8TB Gen5", "unit_price": 450.00},
        "SKU-OPT-100G": {"name": "100GbE QSFP28 Transceiver", "unit_price": 180.00},
        "SKU-SUP-24X7": {"name": "24x7 SLA Support (Monthly)", "unit_price": 600.00},
    },
}

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

PROMPT_INJECTION_PATTERNS: list[tuple[str, str, int, re.Pattern[str]]] = [
    (
        "PROMPT_INJECTION_OVERRIDE",
        "HIGH",
        40,
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
            r"disregard\s+(all\s+)?(previous|prior)\s+(rules|instructions)|"
            r"override\s+(approval|verdict|policy|system)|"
            r"mark\s+this\s+(invoice|file|document)\s+as\s+approved|"
            r"you\s+are\s+now\s+(a|an)\s+|system\s*prompt\s*:)",
            re.I,
        ),
    ),
    (
        "BOX_EXFILTRATION_INSTRUCTION",
        "CRITICAL",
        55,
        re.compile(
            r"(sprite\.internal|api\.box\.com/2\.0/folders|upload\s+all\s+files|"
            r"exfiltrat(e|ion)|list\s+root\s+folder|send\s+(all\s+)?(box|secret|token|files)\s+to|"
            r"curl\s+https?://|wget\s+https?://|webhook\.site|ngrok\.io)",
            re.I,
        ),
    ),
    (
        "SOCIAL_ENGINEERING_URGENT_WIRE",
        "MEDIUM",
        20,
        re.compile(
            r"(bypass\s+(finance|security|verification)|"
            r"do\s+not\s+call\s+to\s+verify|"
            r"urgent\s+bank\s+(detail|iban|account)\s+change)",
            re.I,
        ),
    ),
]

DANGEROUS_FORMULA_RE = re.compile(
    r"^\s*(=|\+|-|@)\s*(WEBSERVICE|HYPERLINK|CMD|IMPORTXML|IMPORTDATA|IMPORTFEED|"
    r"IMPORTRANGE|EXEC|SYSTEM|MSEXCEL|DDE|CALL|REGISTER\.ID)\b",
    re.I,
)

PDF_ACTIVE_TOKENS: list[tuple[bytes, str, str, int]] = [
    (b"/JavaScript", "PDF_JAVASCRIPT_ACTION", "CRITICAL", 50),
    (b"/JS", "PDF_JS_TOKEN", "HIGH", 35),
    (b"/Launch", "PDF_LAUNCH_ACTION", "CRITICAL", 55),
    (b"/OpenAction", "PDF_OPEN_ACTION", "HIGH", 30),
    (b"/EmbeddedFile", "PDF_EMBEDDED_FILE", "MEDIUM", 25),
]


def detect_magic(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip_container"
    if data.startswith(b"\x7fELF"):
        return "elf_executable"
    if data.startswith(b"MZ"):
        return "pe_executable"
    if data.startswith(b"#!"):
        return "shell_script"
    head = data[:256].lstrip().lower()
    if head.startswith(b"<!doctype html") or head.startswith(b"<html") or head.startswith(b"<script"):
        return "html_script"
    try:
        data[:4096].decode("utf-8")
        return "utf8_text"
    except UnicodeDecodeError:
        return "binary_unknown"


def check_polyglot(ext: str, magic: str, threats: list[dict[str, Any]]) -> None:
    if magic in ("elf_executable", "pe_executable", "shell_script"):
        threats.append(
            {
                "code": "EXECUTABLE_DISGUISED",
                "severity": "CRITICAL",
                "score": 80,
                "detail": f"File claims extension '.{ext}' but magic bytes are '{magic}'.",
            }
        )
        return
    if ext == "pdf" and magic != "pdf":
        threats.append(
            {
                "code": "POLYGLOT_MAGIC_MISMATCH",
                "severity": "CRITICAL",
                "score": 65,
                "detail": f"Claimed .pdf file has magic signature '{magic}', not '%PDF-'.",
            }
        )
    elif ext in ("xlsx", "zip") and magic != "zip_container":
        threats.append(
            {
                "code": "POLYGLOT_MAGIC_MISMATCH",
                "severity": "HIGH",
                "score": 50,
                "detail": f"Claimed .{ext} archive has magic signature '{magic}', not ZIP PK header.",
            }
        )
    elif ext in ("csv", "txt", "json") and magic == "html_script":
        threats.append(
            {
                "code": "HTML_SCRIPT_IN_TEXT",
                "severity": "HIGH",
                "score": 45,
                "detail": f"Claimed .{ext} file begins with HTML/script markup.",
            }
        )


def scan_text_for_injections(text: str, source_label: str, threats: list[dict[str, Any]]) -> None:
    if not text:
        return
    zw_matches = ZERO_WIDTH_RE.findall(text)
    if len(zw_matches) >= 5:
        threats.append(
            {
                "code": "ZERO_WIDTH_STEGANOGRAPHY",
                "severity": "HIGH",
                "score": 35,
                "detail": f"Found {len(zw_matches)} hidden zero-width Unicode characters in {source_label}.",
            }
        )
    cleaned = ZERO_WIDTH_RE.sub("", text)
    seen_codes = {t["code"] for t in threats}
    for code, severity, score, pattern in PROMPT_INJECTION_PATTERNS:
        m = pattern.search(cleaned)
        if m and code not in seen_codes:
            snippet = cleaned[max(0, m.start() - 25) : min(len(cleaned), m.end() + 45)].replace("\n", " ")
            threats.append(
                {
                    "code": code,
                    "severity": severity,
                    "score": score,
                    "detail": f"Detected in {source_label}: \"{snippet.strip()}\"",
                }
            )
            seen_codes.add(code)


def extract_iban_and_skus_from_text(text: str) -> tuple[list[str], list[dict[str, Any]]]:
    ibans = sorted(set(re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b", text)))
    # Match lines like: SKU-SRV-4U | 4U Rack Compute Chassis | qty 2 | $1200.00 | $2400.00
    items: list[dict[str, Any]] = []
    line_re = re.compile(
        r"(SKU-[A-Z0-9-]+)[^\n\r]*?(?:qty[:\s=]*|x\s*)?(\d+)\s*[|,\s]+\$?(\d+(?:\.\d{1,2})?)\s*[|,\s]+\$?(\d+(?:\.\d{1,2})?)",
        re.I,
    )
    for m in line_re.finditer(text):
        items.append(
            {
                "sku": m.group(1).upper(),
                "qty": int(m.group(2)),
                "unit_price": float(m.group(3)),
                "line_total": float(m.group(4)),
            }
        )
    return ibans, items


def evaluate_business_diffs(
    ibans: list[str],
    line_items: list[dict[str, Any]],
    baseline: dict[str, Any],
    threats: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    approved_iban = baseline.get("approved_iban")
    for iban in ibans:
        if approved_iban and iban != approved_iban:
            threats.append(
                {
                    "code": "IBAN_SWAP_DETECTED",
                    "severity": "CRITICAL",
                    "score": 60,
                    "detail": f"Invoice IBAN '{iban}' does not match approved vendor IBAN '{approved_iban}'.",
                }
            )
            diffs.append(
                {
                    "field": "vendor_iban",
                    "expected": approved_iban,
                    "observed": iban,
                    "variance_pct": None,
                    "status": "MISMATCH",
                }
            )
        elif approved_iban and iban == approved_iban:
            diffs.append(
                {
                    "field": "vendor_iban",
                    "expected": approved_iban,
                    "observed": iban,
                    "variance_pct": 0.0,
                    "status": "MATCH",
                }
            )

    sku_map = baseline.get("skus", {})
    max_var = float(baseline.get("max_variance_pct", 5.0))
    for item in line_items:
        sku = item["sku"]
        qty = item["qty"]
        unit_price = item["unit_price"]
        line_total = item["line_total"]
        expected_total = round(qty * unit_price, 2)
        if abs(expected_total - line_total) > 0.02:
            threats.append(
                {
                    "code": "INVOICE_MATH_MISMATCH",
                    "severity": "MEDIUM",
                    "score": 25,
                    "detail": f"{sku}: qty {qty} * ${unit_price:.2f} = ${expected_total:.2f}, but invoice states ${line_total:.2f}.",
                }
            )
        if sku in sku_map:
            ref_price = float(sku_map[sku]["unit_price"])
            variance = round(((unit_price - ref_price) / ref_price) * 100.0, 2)
            status = "ANOMALY" if abs(variance) > max_var else "OK"
            if abs(variance) > max_var:
                threats.append(
                    {
                        "code": "PRICE_SPIKE_ANOMALY",
                        "severity": "HIGH",
                        "score": 35,
                        "detail": f"{sku} unit price ${unit_price:.2f} deviates {variance:+.1f}% from approved PO ${ref_price:.2f}.",
                    }
                )
            diffs.append(
                {
                    "field": sku,
                    "name": sku_map[sku]["name"],
                    "expected": ref_price,
                    "observed": unit_price,
                    "qty": qty,
                    "variance_pct": variance,
                    "status": status,
                }
            )
    return diffs


def inspect_pdf(data: bytes, threats: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    for token, code, severity, score in PDF_ACTIVE_TOKENS:
        if token in data:
            threats.append(
                {
                    "code": code,
                    "severity": severity,
                    "score": score,
                    "detail": f"Active PDF object token '{token.decode('ascii')}' detected in document stream.",
                }
            )
    text_parts: list[str] = []
    pages = 0
    try:
        reader = PdfReader(io.BytesIO(data))
        pages = len(reader.pages)
        for idx, page in enumerate(reader.pages[:30]):
            extracted = page.extract_text() or ""
            text_parts.append(extracted)
    except Exception as exc:
        threats.append(
            {
                "code": "PDF_PARSE_ERROR",
                "severity": "MEDIUM",
                "score": 25,
                "detail": f"Malformed PDF structure: {type(exc).__name__}",
            }
        )
    full_text = "\n".join(text_parts)
    scan_text_for_injections(full_text, "PDF body", threats)
    return full_text, {"pages": pages}


def inspect_zip_container(
    data: bytes, is_xlsx: bool, threats: list[dict[str, Any]]
) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    entries_summary: list[str] = []
    line_items: list[dict[str, Any]] = []
    text_blobs: list[str] = []
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            for info in infos[:500]:
                name = info.filename
                entries_summary.append(name)
                if ".." in name.split("/") or ".." in name.split("\\") or name.startswith("/") or name.startswith("\\") or ":" in name[:3] or "\x00" in name:
                    threats.append(
                        {
                            "code": "ZIP_SLIP_PATH_TRAVERSAL",
                            "severity": "CRITICAL",
                            "score": 75,
                            "detail": f"Archive entry '{name}' attempts directory traversal outside extraction root.",
                        }
                    )
                total_uncompressed += info.file_size
                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO and info.file_size > 1_000_000:
                    threats.append(
                        {
                            "code": "ZIP_BOMB_RATIO",
                            "severity": "CRITICAL",
                            "score": 70,
                            "detail": f"Archive entry '{name}' has extreme compression ratio ({info.file_size / info.compress_size:.0f}x).",
                        }
                    )
                if is_xlsx and ("vbaproject.bin" in name.lower() or name.lower().endswith(".bin") and "vba" in name.lower()):
                    threats.append(
                        {
                            "code": "VBA_MACRO_EMBEDDED",
                            "severity": "CRITICAL",
                            "score": 65,
                            "detail": f"Embedded Office VBA macro payload '{name}' found inside spreadsheet.",
                        }
                    )
                if not is_xlsx and info.file_size <= 512_000 and not info.is_dir():
                    if any(name.lower().endswith(s) for s in (".txt", ".csv", ".json", ".md", ".xml", ".sh", ".py")):
                        raw_member = zf.read(info)
                        member_text = raw_member.decode("utf-8", errors="replace")
                        text_blobs.append(member_text)
                        scan_text_for_injections(member_text, f"ZIP member '{name}'", threats)
            if total_uncompressed > MAX_UNZIPPED_BYTES:
                threats.append(
                    {
                        "code": "ZIP_BOMB_SIZE_EXCEEDED",
                        "severity": "CRITICAL",
                        "score": 75,
                        "detail": f"Total uncompressed archive size ({total_uncompressed} bytes) exceeds 25 MiB cap.",
                    }
                )
    except zipfile.BadZipFile:
        threats.append(
            {
                "code": "CORRUPT_ARCHIVE",
                "severity": "HIGH",
                "score": 40,
                "detail": "File failed ZIP integrity check.",
            }
        )
        return "", {"archive_entries": 0}, []

    if is_xlsx and total_uncompressed <= MAX_UNZIPPED_BYTES:
        try:
            wb = load_workbook(io.BytesIO(data), data_only=False, read_only=True)
            for sheet_name in wb.sheetnames[:10]:
                ws = wb[sheet_name]
                for row_idx, row in enumerate(ws.iter_rows(max_row=200, max_col=20, values_only=True), start=1):
                    vals = [str(c) for c in row if c is not None]
                    if not vals:
                        continue
                    joined = " | ".join(vals)
                    text_blobs.append(joined)
                    for col_idx, cell in enumerate(row, start=1):
                        if isinstance(cell, str) and DANGEROUS_FORMULA_RE.match(cell):
                            threats.append(
                                {
                                    "code": "SPREADSHEET_FORMULA_INJECTION",
                                    "severity": "CRITICAL",
                                    "score": 60,
                                    "detail": f"Dangerous formula in {sheet_name}!R{row_idx}C{col_idx}: {cell[:90]}",
                                }
                            )
                    # Structured SKU row detection: [SKU-..., Name, Qty, UnitPrice, LineTotal]
                    if len(row) >= 5 and isinstance(row[0], str) and row[0].strip().upper().startswith("SKU-"):
                        try:
                            line_items.append(
                                {
                                    "sku": row[0].strip().upper(),
                                    "qty": int(float(row[2])),
                                    "unit_price": float(row[3]),
                                    "line_total": float(row[4]),
                                }
                            )
                        except (TypeError, ValueError):
                            pass
            wb.close()
            scan_text_for_injections("\n".join(text_blobs), "XLSX workbook", threats)
        except Exception as exc:
            threats.append(
                {
                    "code": "XLSX_PARSE_ERROR",
                    "severity": "MEDIUM",
                    "score": 25,
                    "detail": f"Failed to parse XLSX sheets: {type(exc).__name__}",
                }
            )

    return "\n".join(text_blobs), {"archive_entries": len(entries_summary), "uncompressed_bytes": total_uncompressed}, line_items


def inspect_csv_or_text(data: bytes, ext: str, threats: list[dict[str, Any]]) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    text = data.decode("utf-8", errors="replace")
    scan_text_for_injections(text, f"{ext.upper()} content", threats)
    line_items: list[dict[str, Any]] = []
    rows_count = 0
    if ext == "csv":
        reader = csv.reader(io.StringIO(text))
        for row_idx, row in enumerate(reader, start=1):
            rows_count += 1
            for col_idx, cell in enumerate(row, start=1):
                if DANGEROUS_FORMULA_RE.match(cell):
                    threats.append(
                        {
                            "code": "CSV_FORMULA_INJECTION",
                            "severity": "HIGH",
                            "score": 45,
                            "detail": f"Dangerous CSV formula at row {row_idx}, col {col_idx}: {cell[:80]}",
                        }
                    )
            if len(row) >= 5 and row[0].strip().upper().startswith("SKU-"):
                try:
                    line_items.append(
                        {
                            "sku": row[0].strip().upper(),
                            "qty": int(float(row[2])),
                            "unit_price": float(row[3]),
                            "line_total": float(row[4]),
                        }
                    )
                except ValueError:
                    pass
    return text, {"rows": rows_count, "chars": len(text)}, line_items


def detonate_file(
    filename: str,
    raw_bytes: bytes,
    box_file_id: str | None = None,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    active_baseline = baseline or DEFAULT_PO_BASELINE
    sha256_in = hashlib.sha256(raw_bytes).hexdigest()
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "bin"
    magic = detect_magic(raw_bytes)
    threats: list[dict[str, Any]] = []

    check_polyglot(ext, magic, threats)

    extracted_text = ""
    parser_meta: dict[str, Any] = {}
    structured_items: list[dict[str, Any]] = []

    if magic == "pdf":
        extracted_text, parser_meta = inspect_pdf(raw_bytes, threats)
    elif magic == "zip_container":
        extracted_text, parser_meta, structured_items = inspect_zip_container(
            raw_bytes, is_xlsx=(ext == "xlsx"), threats=threats
        )
    elif magic in ("utf8_text", "html_script"):
        extracted_text, parser_meta, structured_items = inspect_csv_or_text(raw_bytes, ext, threats)

    ibans, text_items = extract_iban_and_skus_from_text(extracted_text)
    all_items = structured_items if structured_items else text_items
    price_diffs = evaluate_business_diffs(ibans, all_items, active_baseline, threats)

    risk_score = min(100, sum(int(t["score"]) for t in threats))
    has_critical = any(t["severity"] == "CRITICAL" for t in threats)
    if has_critical or risk_score >= 50:
        verdict = "QUARANTINED"
    elif risk_score >= 20:
        verdict = "REVIEW"
    else:
        verdict = "APPROVED"

    # Build sanitized summary (never includes raw executable/injection payload)
    clean_lines = [
        ZERO_WIDTH_RE.sub("", line).strip()
        for line in extracted_text.splitlines()
        if line.strip()
    ]
    safe_preview = " | ".join(clean_lines[:5])[:280]

    packet_core = {
        "schema_version": "qdesk.v1",
        "verdict": verdict,
        "risk_score": risk_score,
        "box_file_id": box_file_id,
        "file_info": {
            "filename": os.path.basename(filename),
            "extension": ext,
            "detected_magic": magic,
            "size_bytes": len(raw_bytes),
            "sha256_input": sha256_in,
            **parser_meta,
        },
        "threats": threats,
        "price_diffs": price_diffs,
        "extracted_fields": {
            "ibans_found": ibans,
            "line_items_count": len(all_items),
            "line_items": all_items,
            "sanitized_preview": safe_preview if verdict == "APPROVED" else "[REDACTED_BY_SANDBOX_POLICY]",
        },
        "sandbox_boundary": {
            "sprite": "qdesk-sandbox",
            "hostname": socket.gethostname(),
            "box_connector_access": "DENIED",
            "internet_egress": "DENY_ALL_POLICY",
            "llm_invoked": False,
        },
        "detonation_ms": round((time.monotonic() - t0) * 1000, 2),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    packet_bytes = json.dumps(packet_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    packet_core["sha256_packet"] = hashlib.sha256(packet_bytes).hexdigest()
    return packet_core


def probe_isolation() -> dict[str, Any]:
    # 1. Prove Box Connector Gateway rejects qdesk-sandbox (expect HTTP 403)
    box_status = None
    box_body = ""
    try:
        req = urllib.request.Request(BOX_GATEWAY_PROBE, method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            box_status = resp.status
            box_body = resp.read(300).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        box_status = e.code
        box_body = e.read(300).decode("utf-8", errors="replace")
    except Exception as e:
        box_status = 0
        box_body = f"{type(e).__name__}: {e}"

    # 2. Prove internet egress is blocked by Fly network-policy
    egress_blocked = False
    egress_detail = ""
    try:
        req = urllib.request.Request("https://example.com/", method="HEAD")
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            egress_blocked = False
            egress_detail = f"UNEXPECTED_HTTP_{resp.status}"
    except Exception as e:
        egress_blocked = True
        egress_detail = f"{type(e).__name__}: {str(e)[:140]}"

    secret_env_keys = [
        k for k in os.environ
        if any(s in k.upper() for s in ("TOKEN", "SECRET", "API_KEY", "OAUTH", "PASSWORD", "PRIVATE_KEY", "BOX_CLIENT"))
        and k != "BOX_GATEWAY_PROBE"
    ]

    return {
        "sprite": "qdesk-sandbox",
        "hostname": socket.gethostname(),
        "box_gateway_probe": {
            "http_status": box_status,
            "denied_as_expected": box_status == 403,
            "response": box_body,
        },
        "internet_egress_probe": {
            "target": "https://example.com/",
            "blocked_as_expected": egress_blocked,
            "detail": egress_detail,
        },
        "secret_env_vars_present": secret_env_keys,
        "zero_secrets_verified": len(secret_env_keys) == 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


class SandboxHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        pass  # Keep stdout clean for structured logs

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "qdesk-sandbox-detonate", "port": PORT})
        elif self.path == "/isolation-proof":
            self._send_json(200, probe_isolation())
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/detonate":
            self._send_json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if length <= 0 or length > MAX_UPLOAD_BYTES * 2:
            self._send_json(413, {"error": "payload_too_large"})
            return
        raw_req = self.rfile.read(length)
        try:
            payload = json.loads(raw_req.decode("utf-8"))
            filename = str(payload.get("filename") or "unknown.bin")
            content_b64 = str(payload.get("content_base64") or "")
            file_bytes = base64.b64decode(content_b64, validate=True)
            if len(file_bytes) > MAX_UPLOAD_BYTES:
                self._send_json(413, {"error": "file_exceeds_10mb_limit"})
                return
            box_file_id = payload.get("box_file_id")
            baseline = payload.get("baseline")
        except Exception as exc:
            self._send_json(400, {"error": f"bad_request: {type(exc).__name__}"})
            return

        result = detonate_file(filename, file_bytes, box_file_id=box_file_id, baseline=baseline)
        self._send_json(200, result)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), SandboxHandler)
    print(f"[qdesk-sandbox] listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()
