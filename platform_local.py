"""Local bilingual (English/Arabic) offline email triage workbench.

Start locally on Windows:
    .\\.venv\\Scripts\\python.exe platform_local.py
"""

from __future__ import annotations

import datetime as dt
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import parse_qs, unquote, urlsplit

from phishing_analyzer.cli import InputValidationError, _verify_looks_like_email
from phishing_analyzer.config import (
    load_env_settings,
    load_scoring_config,
    resolve_trusted_authserv_ids,
)
from phishing_analyzer.enrichment import enrich_iocs
from phishing_analyzer.extractor import (
    classify_ip,
    defang_domain,
    defang_email,
    defang_ip,
    defang_url,
    extract_iocs,
)
from phishing_analyzer.models import (
    EnrichmentSummary,
    IOCBundle,
    IOCType,
    LookupStatus,
    ParsedEmail,
    ScoreResult,
    Verdict,
)
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.pdf_parser import PDFValidationError, parse_pdf_bytes
from phishing_analyzer.report import defang_free_text, redact_sensitive_strings
from phishing_analyzer.scoring import score_email

ROOT = Path(__file__).resolve().parent
SAMPLES_DIR = ROOT / "samples"
HOST = "127.0.0.1"
PORT = 8765
MAX_SIZE_MB = 25.0
LIMIT = int(MAX_SIZE_MB * 1024 * 1024)

# Fixed server-side allowlist mapping sample IDs to actual synthetic .eml filenames in samples/
SAMPLE_ALLOWLIST: dict[str, dict[str, str]] = {
    "clean": {
        "filename": "clean_newsletter.eml",
        "label_en": "Clean newsletter",
        "label_ar": "نشرة إخبارية سليمة",
    },
    "suspicious": {
        "filename": "suspicious_vendor_invoice.eml",
        "label_en": "Suspicious vendor invoice",
        "label_ar": "فاتورة مورّد مشبوهة",
    },
    "malicious": {
        "filename": "malicious_credential_phish.eml",
        "label_en": "Malicious credential phish",
        "label_ar": "تصيّد بيانات دخول خبيث",
    },
}

AR_RULES: dict[str, str] = {
    "spf_fail": "فشل مصادقة SPF أو خطأ دائم (permerror)",
    "spf_softfail": "تحذير مصادقة SPF (softfail)",
    "dkim_fail": "فشل التحقق من توقيع DKIM",
    "dmarc_fail": "فشل محاذاة أو سياسة DMARC",
    "missing_auth": "غياب نتائج مصادقة موثقة (SPF / DKIM / DMARC)",
    "auth_header_conflict": "تعارض أو عدم موثوقية ترويسات Authentication-Results (احتمال تزوير)",
    "missing_from_header": "غياب ترويسة المرسل From أو تعذّر تحليلها",
    "duplicate_from_header": "تكرار ترويسة المرسل From (احتمال تهريب ترويسات)",
    "reply_to_domain_mismatch": "اختلاف نطاق عنوان الرد (Reply-To) عن نطاق المرسل (From)",
    "return_path_domain_mismatch": "اختلاف نطاق مسار الإرجاع (Return-Path) عن المرسل دون نجاح DMARC موثق",
    "display_name_spoof": "اسم العرض للمرسل يتضمن بريدًا أو نطاقًا مخالفًا لنطاق الإرسال الفعلي",
    "ip_literal_url": "رابط يستخدم عنوان IP مباشر بدلًا من اسم نطاق",
    "anchor_href_mismatch": "النص الظاهر للرابط في HTML يعرض نطاقًا يختلف عن الوجهة الفعلية (href)",
    "punycode_domain": "رصد نطاق مرمّز بترميز Punycode (xn--) في المرسل أو الروابط",
    "url_at_obfuscation": "استخدام الرمز '@' للتمويه قبل النطاق الفعلي في الرابط",
    "suspicious_tld": "استخدام نطاق علوي (TLD) مرتفع الخطورة",
    "insecure_http_credential_url": "رابط HTTP غير مشفّر يشير إلى مسار تسجيل دخول أو بيانات اعتماد",
    "urgency_keywords": "تضمّن العنوان أو المحتوى عبارات استعجال واستدراج تصيّدية متعددة",
    "executable_or_script_attachment": "مرفق بامتداد تنفيذي أو نص برمجي أو صورة قرص خطرة",
    "double_extension_attachment": "مرفق بامتداد مزدوج مضلل (مثل .pdf.exe)",
    "macro_or_smuggling_attachment": "مرفق يدعم وحدات الماكرو أو تهريب HTML/SVG",
    "vt_malicious_high": "رصد خبيث متعدد المحركات في VirusTotal",
    "vt_malicious_low": "رصد خبيث منخفض العدد في VirusTotal",
    "vt_suspicious": "رصد مشبوه في VirusTotal",
}

AR_CATEGORIES: dict[str, str] = {
    "authentication": "المصادقة",
    "headers": "الترويسات",
    "urls_content": "الروابط والمحتوى",
    "attachments": "المرفقات",
    "threat_intel": "استخبارات التهديدات",
}

AR_IOC_TYPES: dict[str, str] = {
    "sha256": "بصمة SHA-256",
    "url": "رابط URL",
    "domain": "نطاق Domain",
    "ip": "عنوان IP",
}

ERROR_MESSAGES: dict[str, tuple[str, str]] = {
    "empty_file": (
        "The selected file is empty (0 bytes or whitespace only). Choose a non-empty .eml or .pdf file.",
        "الملف المحدد فارغ (0 بايت أو مسافات فقط). يرجى اختيار ملف صالح بصيغة ‎.eml‎ أو ‎.pdf‎.",
    ),
    "oversized_file": (
        "The selected file exceeds the 25 MiB limit. Choose an .eml or .pdf file up to 25 MiB.",
        "يتجاوز حجم الملف الحد الأقصى المسموح به (25 ميبيبايت). يرجى اختيار ملف ‎.eml‎ أو ‎.pdf‎ لا يتجاوز 25 ميبيبايت.",
    ),
    "invalid_extension": (
        "Unsupported file extension. Choose a file ending with .eml or .pdf.",
        "امتداد الملف غير مدعوم. يرجى اختيار ملف ينتهي بالامتداد ‎.eml‎ أو ‎.pdf‎.",
    ),
    "invalid_eml": (
        "Invalid email format: file is not a valid RFC 5322 .eml message (binary file or missing email headers).",
        "تنسيق الملف غير صالح: الملف ليس رسالة بريد إلكتروني صالحة وفق معيار RFC 5322 (محتوى ثنائي أو ترويسات بريد مفقودة).",
    ),
    "invalid_pdf": (
        "Invalid PDF file: the uploaded .pdf file is missing a valid %PDF- header or is corrupted.",
        "ملف PDF غير صالح: الملف المرفوع لا يحتوي على ترويسة ‎%PDF-‎ صحيحة أو أنه تالف.",
    ),
    "invalid_sample": (
        "Unknown sample ID. Select one of the allowlisted synthetic samples.",
        "معرّف العينة غير صالح. يرجى اختيار إحدى العينات التجريبية المعتمدة.",
    ),
    "server_error": (
        "Unable to complete local analysis. Verify the local server is running on 127.0.0.1.",
        "تعذّر إكمال التحليل المحلي. تحقق من عمل الخادم المحلي على العنوان 127.0.0.1.",
    ),
}

STYLE = """
*{box-sizing:border-box}
html{font-size:16px}
body{margin:0;background:#f2f5f4;color:#162d31;font:16px/1.6 'Segoe UI',Tahoma,Arial,sans-serif}
[dir="rtl"],[dir="rtl"] h1,[dir="rtl"] h2,[dir="rtl"] h3,[dir="rtl"] b,[dir="rtl"] th,[dir="rtl"] td,[dir="rtl"] button{letter-spacing:normal!important;font-kerning:normal}
header{background:#123438;color:#fff;padding:14px max(5vw,24px);display:flex;align-items:center;justify-content:space-between;gap:16px}
header b{letter-spacing:.03em;font-size:15px}
main{max-width:1000px;margin:28px auto 48px;padding:0 20px}
h1{font-size:clamp(26px,4vw,38px);line-height:1.2;margin:8px 0 10px;color:#0f2c30}
h2{font-size:20px;line-height:1.3;margin:0 0 12px;color:#123438}
h3{font-size:16px;line-height:1.35;margin:16px 0 8px;color:#1c4247}
p{margin:8px 0}
.hero-intro{color:#355256;margin-bottom:18px}
.panel,section.report-card{background:#fff;border:1px solid #cbd9d6;border-radius:12px;padding:20px 22px;margin:16px 0}
.control-grid{display:grid;grid-template-columns:1fr;gap:16px}
.upload-box,.sample-box{background:#f8fbfa;border:1px solid #d7e3e0;border-radius:10px;padding:14px 16px}
.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
button,select{font:inherit;border-radius:8px;padding:8px 15px}
button{background:#126058;color:#fff;border:1px solid transparent;cursor:pointer;font-weight:600;transition:background .15s}
button:hover:not(:disabled){background:#0d4b45}
button:disabled{opacity:.48;cursor:not-allowed}
button.sample-btn{background:#fff;color:#123438;border:1px solid #b6cbc7;font-weight:500;display:inline-flex;align-items:center;gap:8px;padding:7px 12px}
button.sample-btn:hover:not(:disabled){background:#eaf3f1;border-color:#126058}
button.sample-btn.active{background:#e1f1ee;border-color:#126058;color:#0c443e;font-weight:600}
select{background:#fff;color:#143338;border:1px solid #b6cbc7;padding:6px 12px}
input[type="file"]{font:inherit;max-width:100%}
.source-bar{margin-top:12px;padding:9px 12px;background:#eef5f3;border-radius:8px;font-size:14px;color:#1d3f44;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.status-msg{margin:12px 0;padding:11px 14px;border-radius:8px;font-weight:500}
.status-msg:empty{display:none}
.status-progress{background:#e7f2f7;border-inline-start:4px solid #1d6fa5;color:#103c5a}
.status-error{background:#fdf0ef;border-inline-start:4px solid #b92c28;color:#6e1715}
.toolbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:14px 0}
.toolbar[hidden]{display:none!important}
.toolbar-hint{font-size:13px;color:#46615f}
.report-hero{border-top:5px solid #488978}
.report-hero.verdict-clean{border-top-color:#2b7a5b}
.report-hero.verdict-suspicious{border-top-color:#c2780e}
.report-hero.verdict-malicious{border-top-color:#b92c28}
.verdict-row{display:flex;align-items:baseline;justify-content:space-between;gap:14px;flex-wrap:wrap;margin:6px 0 12px}
.verdict-badge{display:inline-block;padding:5px 12px;border-radius:999px;font-weight:700;font-size:15px}
.verdict-clean .verdict-badge{background:#e3f3ec;color:#16563d;border:1px solid #9fd2bc}
.verdict-suspicious .verdict-badge{background:#fef3df;color:#8a4f00;border:1px solid #efb968}
.verdict-malicious .verdict-badge{background:#fde8e8;color:#8e1b18;border:1px solid #e69a98}
.score-box{font-size:30px;font-weight:700;color:#123438}
.score-sub{font-size:13px;color:#46615f;margin-top:2px}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin:12px 0;padding:12px;background:#f7faf9;border:1px solid #dce7e4;border-radius:8px;font-size:14px}
.meta-item span{display:block;font-size:12px;color:#4c6765}
.callout{padding:11px 14px;border-radius:8px;margin:10px 0;font-size:14px}
.callout-offline{background:#edf4f8;border-inline-start:4px solid #2b6cb0;color:#173b5e}
.callout-warn{background:#fff8e8;border-inline-start:4px solid #c2780e;color:#663c00}
.callout-danger{background:#fdf0ef;border-inline-start:4px solid #b92c28;color:#6e1715}
.callout-ok{background:#e8f5ee;border-inline-start:4px solid #2b7a5b;color:#154934}
table{border-collapse:collapse;width:100%;table-layout:fixed;margin:8px 0;font-size:14px}
th,td{text-align:start;vertical-align:top;padding:8px 9px;border-bottom:1px solid #dce5e2;overflow-wrap:anywhere;word-break:break-word}
th{background:#f4f8f7;color:#16383c;font-weight:600;border-bottom:2px solid #c5d5d1}
code.ltr{direction:ltr;unicode-bidi:isolate;display:inline-block;max-width:100%;text-align:left;font-family:Consolas,'Courier New',monospace;font-size:.88em;background:#f1f5f4;color:#132f33;padding:2px 6px;border-radius:4px;overflow-wrap:anywhere;word-break:normal}
code.ltr.hash,code.ltr.url-ioc{word-break:break-all}
.rule-id{display:inline-block;margin-top:2px;font-size:12px;color:#42605d}
.badge-status{display:inline-block;padding:2px 7px;border-radius:5px;font-size:12px;font-weight:600}
.badge-unverified{background:#fff3d6;color:#7a4600;border:1px solid #ecc371}
.badge-verified{background:#e3f3ec;color:#16563d;border:1px solid #9fd2bc}
.badge-mismatch{background:#fde8e8;color:#8e1b18;border:1px solid #e69a98}
.kv-list{margin:8px 0;padding:0;list-style:none;font-size:14px}
.kv-list li{padding:4px 0;border-bottom:1px dashed #e2ebe8}
.kv-list li:last-child{border-bottom:0}
.limitations-list{margin:8px 0;padding-inline-start:20px;font-size:14px}
.limitations-list li{margin:5px 0}
small{color:#46615f}
@page{size:A4 portrait;margin:11mm 13mm}
@media print{
  header,.hero-intro,.panel,#status,#report-toolbar,.no-print{display:none!important}
  html,body{background:#fff!important;color:#111!important;font-size:9.5pt;line-height:1.38;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  main{max-width:none!important;width:100%!important;margin:0!important;padding:0!important}
  section.report-card{border:1px solid #cfd8d6!important;border-radius:6px!important;padding:10px 12px!important;margin:0 0 8px 0!important;box-shadow:none!important}
  .score-box{font-size:19pt}
  .meta-grid{margin:8px 0;padding:8px 10px;gap:8px}
  .callout{padding:8px 11px;margin:7px 0;font-size:9pt}
  h2{font-size:12.5pt;margin:0 0 5px;break-after:avoid;page-break-after:avoid}
  h3{font-size:10.2pt;margin:8px 0 4px;break-after:avoid;page-break-after:avoid}
  table{font-size:8.6pt;table-layout:fixed;width:100%;margin:5px 0}
  th,td{padding:4px 6px}
  code.ltr{font-size:8pt;background:#f4f6f6!important;border:1px solid #e1e7e6;padding:1px 4px}
  thead{display:table-header-group}
  tr,.callout,.meta-grid,.report-hero,.kv-list,.kv-list li{break-inside:avoid;page-break-inside:avoid}
}
"""


class WebInputError(ValueError):
    """Structured HTTP validation error carrying an error code and HTTP status."""

    def __init__(self, error_code: str, http_status: int = 400) -> None:
        super().__init__(error_code)
        self.error_code = error_code
        self.http_status = http_status


def list_available_samples() -> list[dict[str, object]]:
    """Return metadata for allowlisted synthetic samples discovered in samples/."""
    discovered: list[dict[str, object]] = []
    samples_root = SAMPLES_DIR.resolve()
    for sample_id, meta in SAMPLE_ALLOWLIST.items():
        candidate = (SAMPLES_DIR / meta["filename"]).resolve()
        if candidate.parent == samples_root and candidate.is_file():
            discovered.append({
                "id": sample_id,
                "filename": meta["filename"],
                "label_en": meta["label_en"],
                "label_ar": meta["label_ar"],
                "size_bytes": candidate.stat().st_size,
            })
    return discovered


def resolve_allowlisted_sample(sample_id: str) -> tuple[str, bytes]:
    """Validate `sample_id` against fixed server allowlist and read its .eml bytes."""
    meta = SAMPLE_ALLOWLIST.get(sample_id.strip())
    if meta is None:
        raise WebInputError("invalid_sample", 400)
    samples_root = SAMPLES_DIR.resolve()
    sample_path = (SAMPLES_DIR / meta["filename"]).resolve()
    if sample_path.parent != samples_root or not sample_path.is_file():
        raise WebInputError("invalid_sample", 400)
    return meta["filename"], sample_path.read_bytes()


def sanitize_upload_filename(raw_header: str | None) -> str:
    """Sanitize optional uploaded filename header without ever touching disk paths."""
    if not raw_header:
        return "uploaded_email.eml"
    decoded = unquote(raw_header)
    cleaned = "".join(ch for ch in decoded if ch >= " " and ch != "\x7f").strip()
    basename = PureWindowsPath(PurePosixPath(cleaned).name).name.strip()
    if not basename:
        return "uploaded_email.eml"
    return basename[:120]


def analyze_email_bytes(
    raw: bytes,
    *,
    source_name: str = "uploaded_email.eml",
    analyzed_at: dt.datetime | None = None,
) -> dict[str, object]:
    """Run the offline analyzer pipeline on raw .eml or .pdf bytes and render EN/AR HTML reports."""
    if not raw or not raw.strip():
        raise WebInputError("empty_file", 400)
    if len(raw) > LIMIT:
        raise WebInputError("oversized_file", 413)

    lower_name = source_name.lower()
    is_pdf = lower_name.endswith(".pdf")
    is_eml = lower_name.endswith(".eml")
    if not (is_eml or is_pdf):
        raise WebInputError("invalid_extension", 400)

    env = load_env_settings(ROOT / ".env")
    config = load_scoring_config(ROOT / "config/scoring_rules.toml")
    secrets = (env.vt_api_key,) if env.vt_api_key else ()

    if is_pdf:
        try:
            parsed_email = parse_pdf_bytes(raw, source_name=source_name)
        except PDFValidationError as exc:
            raise WebInputError("invalid_pdf", 400) from exc
    else:
        try:
            _verify_looks_like_email(raw, Path(source_name))
        except InputValidationError as exc:
            raise WebInputError("invalid_eml", 400) from exc
        trusted_ids = resolve_trusted_authserv_ids(env, config)
        parsed_email = parse_eml_bytes(raw, trusted_authserv_ids=trusted_ids or None)

    iocs = extract_iocs(parsed_email)
    enrichment = enrich_iocs(iocs, env, offline=True)
    score_result = score_email(parsed_email, iocs, enrichment, config)

    ts = (analyzed_at or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
    analyzed_at_str = ts.strftime("%Y-%m-%d %H:%M:%S UTC (+00:00)")

    html_en = _render_report_html(
        parsed_email,
        iocs,
        enrichment,
        score_result,
        source_name=source_name,
        analyzed_at_str=analyzed_at_str,
        secrets=secrets,
        ar=False,
    )
    html_ar = _render_report_html(
        parsed_email,
        iocs,
        enrichment,
        score_result,
        source_name=source_name,
        analyzed_at_str=analyzed_at_str,
        secrets=secrets,
        ar=True,
    )

    return {
        "ok": True,
        "filename": source_name,
        "analyzed_at": analyzed_at_str,
        "verdict": str(score_result.verdict),
        "verdict_label": score_result.verdict_label,
        "score": score_result.score,
        "raw_score": score_result.raw_score,
        "is_capped": score_result.raw_score > score_result.score,
        "is_overridden": score_result.is_overridden,
        "completeness": str(enrichment.completeness),
        "triggered_rules": [
            {
                "rule_id": hit.rule_id,
                "category": hit.category,
                "points": hit.points,
                "name_en": hit.description,
                "name_ar": AR_RULES.get(hit.rule_id, hit.description),
                "evidence": redact_sensitive_strings(defang_free_text(hit.evidence), secrets),
            }
            for hit in score_result.triggered_rules
        ],
        "html": {
            "en": html_en,
            "ar": html_ar,
        },
    }


def render(raw: bytes, ar: bool = False, *, source_name: str = "upload.eml") -> str:
    """Backward-compatible helper returning rendered HTML in English or Arabic."""
    result = analyze_email_bytes(raw, source_name=source_name)
    html_map = result["html"]
    assert isinstance(html_map, dict)
    return str(html_map["ar" if ar else "en"])


def _render_report_html(
    parsed_email: ParsedEmail,
    iocs: IOCBundle,
    enrichment: EnrichmentSummary,
    score_result: ScoreResult,
    *,
    source_name: str,
    analyzed_at_str: str,
    secrets: tuple[str, ...],
    ar: bool,
) -> str:
    choose = lambda en_txt, ar_txt: ar_txt if ar else en_txt

    def clean_text(val: object) -> str:
        raw_str = " ".join(str(val).split())
        defanged = defang_free_text(raw_str)
        return redact_sensitive_strings(defanged, secrets)

    def safe_bdi(val: object) -> str:
        return f"<bdi>{escape(clean_text(val))}</bdi>"

    def code_ltr(val: object, extra_cls: str = "", *, defang: bool = False) -> str:
        text = clean_text(val) if defang else redact_sensitive_strings(" ".join(str(val).split()), secrets)
        cls = f"ltr {extra_cls}".strip()
        return f'<bdi dir="ltr"><code class="{cls}" dir="ltr">{escape(text)}</code></bdi>'

    def format_ioc_code(ioc_type: IOCType, ioc_val: str) -> str:
        if ioc_type == IOCType.URL:
            defanged = defang_free_text(defang_url(ioc_val))
            return code_ltr(defanged, "url-ioc")
        if ioc_type == IOCType.DOMAIN:
            return code_ltr(defang_domain(ioc_val))
        if ioc_type == IOCType.IP:
            return code_ltr(defang_ip(ioc_val))
        return code_ltr(ioc_val, "hash")

    def render_table(headers: list[str], rows: list[list[str]], col_widths: list[int]) -> str:
        colgroup = "<colgroup>" + "".join(f'<col style="width:{w}%">' for w in col_widths) + "</colgroup>"
        thead = "<thead><tr>" + "".join(f"<th>{escape(h)}</th>" for h in headers) + "</tr></thead>"
        tbody = (
            "<tbody>"
            + "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
            + "</tbody>"
        )
        return f"<table>{colgroup}{thead}{tbody}</table>"

    verdict_enum = score_result.verdict
    verdict_cls = f"verdict-{str(verdict_enum).lower()}"
    verdict_labels = {
        Verdict.CLEAN: choose(
            "CLEAN (Unverified — Offline Mode)",
            "منخفض الخطورة (غير مؤكد — وضع عدم الاتصال)",
        ),
        Verdict.SUSPICIOUS: choose(
            "SUSPICIOUS (Offline Mode — Hold for Review)",
            "مشبوه (وضع عدم الاتصال — يُحجز للمراجعة)",
        ),
        Verdict.MALICIOUS: choose(
            "MALICIOUS (Offline Mode)",
            "خبيث / تصيّدي (وضع عدم الاتصال)",
        ),
    }
    verdict_text = verdict_labels.get(verdict_enum, str(verdict_enum))

    verdict_icons = {
        Verdict.CLEAN: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M12 11v6 M12 7v.1",
        Verdict.SUSPICIOUS: "M12 3l10 18H2z M12 9v5 M12 17v.1",
        Verdict.MALICIOUS: "M8 2h8l6 6v8l-6 6H8l-6-6V8z M12 7v6 M12 17v.1",
    }
    icon = (
        '<svg class="icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24">'
        f'<path d="{verdict_icons[verdict_enum]}"/></svg>'
    )
    clean_note = choose(
        "The score is below the suspicious threshold. Offline reputation checks were skipped.",
        "الدرجة دون حدّ الاشتباه. لم تُفحص سمعة المؤشرات في وضع عدم الاتصال.",
    ) if verdict_enum == Verdict.CLEAN else ""

    score_cap_html = ""
    if score_result.raw_score != score_result.score:
        score_cap_html = (
            f'<div class="score-sub">'
            + choose(
                f"Capped at 100 (uncapped raw rule sum: {score_result.raw_score} pts)",
                f"مقيّد عند الحد الأقصى 100 (مجموع النقاط الخام غير المقيّد: {score_result.raw_score} نقطة)",
            )
            + "</div>"
        )

    susp_min = score_result.suspicious_threshold
    mal_min = score_result.malicious_threshold
    thresholds_note = choose(
        f"Thresholds: 0–{susp_min - 1} CLEAN · {susp_min}–{mal_min - 1} SUSPICIOUS · {mal_min}–100 MALICIOUS",
        f"حدود التصنيف: 0–{susp_min - 1} منخفض الخطورة · {susp_min}–{mal_min - 1} مشبوه · {mal_min}–100 خبيث",
    )

    sections: list[str] = []

    # 1. Top Executive Summary & Verdict Card
    hero_parts: list[str] = [
        f'<section class="report-card report-hero {verdict_cls}">',
        f"<h2>{escape(choose('Phishing Email Triage Report', 'تقرير فرز وتحليل البريد التصيّدي'))}</h2>",
        f'<p>{clean_note}</p>' if clean_note else '',
        '<div class="verdict-row">',
        f'<span class="verdict-badge">{icon}{escape(verdict_text)}</span>',
        f'<div><div class="score-box"><bdi dir="ltr">{score_result.score} / 100</bdi></div>{score_cap_html}</div>',
        "</div>",
        f'<div class="score-sub">{escape(thresholds_note)}</div>',
        '<div class="meta-grid">',
        f'<div class="meta-item"><span>{escape(choose("Analyzed File", "الملف المحلّل"))}</span>{code_ltr(source_name)}</div>',
        f'<div class="meta-item"><span>{escape(choose("Analyzed At (Timezone)", "وقت التحليل (المنطقة الزمنية)"))}</span>{code_ltr(analyzed_at_str)}</div>',
        f'<div class="meta-item"><span>{escape(choose("Enrichment Mode", "وضع الإثراء السمعي"))}</span>{escape(choose("Offline Only · 0 HTTP Requests", "محلي دون اتصال · 0 طلبات خارجية"))} ({code_ltr(str(enrichment.completeness))})</div>',
        "</div>",
        '<div class="callout callout-offline">'
        + choose(
            escape(
                "Offline Status: Static header, MIME, attachment, QR, and URL analysis ran locally on 127.0.0.1. External VirusTotal reputation lookups were skipped, so unchecked indicators are not verified benign."
            ),
            'حالة عدم الاتصال: تم إجراء التحليل الساكن للترويسات وبنية <bdi dir="ltr">MIME</bdi> والمرفقات ورموز <bdi dir="ltr">QR</bdi> والروابط محليًا على <bdi dir="ltr">127.0.0.1</bdi>. تم تخطّي فحوص السمعة الخارجية عبر <bdi dir="ltr">VirusTotal</bdi>؛ لذا لا تُعدّ المؤشرات غير المفحوصة آمنة تلقائيًا.',
        )
        + "</div>",
    ]

    if score_result.override_reasons:
        for reason in score_result.override_reasons:
            hero_parts.append(
                '<div class="callout callout-danger"><strong>'
                + escape(choose("High-Confidence Override (Forced MALICIOUS): ", "تجاوز عالي الثقة (فرض تصنيف خبيث): "))
                + f"</strong>{safe_bdi(reason)}</div>"
            )

    if parsed_email.is_truncated:
        for trunc_reason in parsed_email.truncation_reasons:
            hero_parts.append(
                '<div class="callout callout-warn"><strong>'
                + escape(choose("MIME Truncation Warning: ", "تحذير اقتطاع بنية الرسالة: "))
                + f"</strong>{safe_bdi(trunc_reason)}</div>"
            )

    if verdict_enum == Verdict.CLEAN:
        hero_parts.append(
            '<div class="callout callout-warn">'
            + escape(
                choose(
                    "Note on CLEAN Verdict: Automated static rules did not cross the suspicious threshold (25). Absence of detected triggers is not proof of sender legitimacy.",
                    "ملاحظة حول التصنيف المنخفض: لم تتجاوز القواعد الآلية عتبة الاشتباه (25). عدم تفعيل القواعد لا يُعدّ دليلًا قاطعًا على سلامة الرسالة أو موثوقية المرسل.",
                )
            )
            + "</div>"
        )

    hero_parts.append("</section>")
    sections.append("".join(hero_parts))

    # 2. Triggered Risk Rules & Evidence
    if score_result.triggered_rules:
        rule_rows: list[list[str]] = []
        for hit in score_result.triggered_rules:
            rule_title = AR_RULES.get(hit.rule_id, hit.description) if ar else hit.description
            cat_label = AR_CATEGORIES.get(hit.category, hit.category) if ar else hit.category
            name_cell = (
                f"<div><strong>{escape(rule_title)}</strong></div>"
                f'<div class="rule-id">{escape(cat_label)} · {code_ltr(hit.rule_id)}</div>'
            )
            pts_cell = code_ltr(f"+{hit.points}")
            ev_cell = code_ltr(hit.evidence, defang=True)
            rule_rows.append([name_cell, pts_cell, ev_cell])

        total_summary = (
            choose(
                f"Triggered rules sum: {score_result.raw_score} pts → Final score: {score_result.score} / 100",
                f"مجموع نقاط القواعد المفعّلة: {score_result.raw_score} نقطة ← الدرجة النهائية: {score_result.score} / 100",
            )
        )
        rules_body = (
            render_table(
                [
                    choose("Triggered Rule", "القاعدة المفعّلة"),
                    choose("Points", "النقاط"),
                    choose("Specific Evidence from Email (Defanged)", "الدليل المحدد من الرسالة (معطّل)"),
                ],
                rule_rows,
                [34, 12, 54],
            )
            + f'<p><small>{escape(total_summary)}</small></p>'
        )
    else:
        rules_body = f"<p>{escape(choose('No risk-scoring rules were triggered (0 points added).', 'لم تتفعّل أي قاعدة من قواعد المخاطر (0 نقطة مضافة).'))}</p>"

    sections.append(
        f'<section class="report-card"><h2>{escape(choose("1. Risk Score Breakdown & Evidence", "1. تفصيل درجة الخطورة والأدلة"))}</h2>{rules_body}</section>'
    )

    # 3. Sender Identity & Authentication Trust Analysis
    hdrs = parsed_email.headers
    auth = hdrs.auth_results

    def fmt_addr(addr_obj: object) -> str:
        if addr_obj is None:
            return f"<em>{escape(choose('Missing', 'غير موجود'))}</em>"
        from phishing_analyzer.models import EmailAddress

        assert isinstance(addr_obj, EmailAddress)
        if not addr_obj.address:
            return safe_bdi(addr_obj.raw or choose("Empty", "فارغ"))
        addr_code = code_ltr(defang_email(addr_obj.address))
        if addr_obj.display_name:
            return f"{safe_bdi(addr_obj.display_name)} ({addr_code})"
        return addr_code

    if auth.is_verified:
        trusted_mta = code_ltr(defang_domain(auth.trusted_authserv_id or ""))
        trust_callout = (
            '<div class="callout callout-ok"><strong>'
            + escape(choose("Trusted Authentication Result: ", "نتيجة مصادقة موثوقة: "))
            + "</strong>"
            + escape(
                choose(
                    "Validated against configured trusted receiving mail server ",
                    "تم التحقق منها عبر خادم البريد المستقبِل الموثوق ",
                )
            )
            + f"{trusted_mta}.</div>"
        )
        trust_cell = (
            f'<span class="badge-status badge-verified">{escape(choose("Verified by trusted MTA", "موثقة من خادم معتمد"))}</span> '
            f"{trusted_mta}"
        )
        claim_tag = ""
    else:
        trust_callout = (
            '<div class="callout callout-warn"><strong>'
            + escape(
                choose(
                    "Unverified Header Claims (Not Trusted): ",
                    "ادعاءات ترويسة غير مؤكدة (غير موثوقة): ",
                )
            )
            + "</strong>"
            + choose(
                escape(
                    "No trusted_authserv_ids allowlist matched this message's Authentication-Results header. SPF/DKIM/DMARC values below are raw header claims that could be forged by the sender."
                ),
                'لم تطابق ترويسة <bdi dir="ltr">Authentication-Results</bdi> أي خادم معتمد في قائمة <bdi dir="ltr">trusted_authserv_ids</bdi>. قيم <bdi dir="ltr">SPF</bdi> و<bdi dir="ltr">DKIM</bdi> و<bdi dir="ltr">DMARC</bdi> أدناه مقروءة من الترويسة الخام وقد تكون مزوّرة من المرسل.',
            )
            + "</div>"
        )
        trust_cell = f'<span class="badge-status badge-unverified">{escape(choose("Unverified header claim", "ادعاء ترويسة غير مؤكد"))}</span>'
        claim_tag = f' <small>({escape(choose("claim", "ادعاء"))})</small>'

    auth_table = render_table(
        [
            "SPF",
            "DKIM",
            "DMARC",
            choose("Verification Provenance", "مصدر وموثوقية التحقق"),
        ],
        [[
            f"{code_ltr(auth.spf)}{claim_tag}",
            f"{code_ltr(auth.dkim)}{claim_tag}",
            f"{code_ltr(auth.dmarc)}{claim_tag}",
            trust_cell,
        ]],
        [18, 18, 18, 46],
    )

    identity_html = (
        '<ul class="kv-list">'
        f"<li><strong>{escape(choose('From:', 'المرسل (From):'))}</strong> {fmt_addr(hdrs.from_addr)}</li>"
        f"<li><strong>{escape(choose('Reply-To:', 'عنوان الرد (Reply-To):'))}</strong> {fmt_addr(hdrs.reply_to)}</li>"
        f"<li><strong>{escape(choose('Return-Path:', 'مسار الإرجاع (Return-Path):'))}</strong> {fmt_addr(hdrs.return_path)}</li>"
        f"<li><strong>{escape(choose('Subject:', 'الموضوع (Subject):'))}</strong> {safe_bdi(hdrs.subject or choose('Empty', 'فارغ'))}</li>"
        f"<li><strong>{escape(choose('Date:', 'التاريخ (Date):'))}</strong> {code_ltr(hdrs.date or choose('Missing', 'غير موجود'))}</li>"
        "</ul>"
    )

    anomalies_html = ""
    combined_warnings = (*auth.conflicts, *hdrs.anomalies)
    if combined_warnings:
        items = "".join(f"<li>{safe_bdi(w)}</li>" for w in combined_warnings)
        anomalies_html = (
            f"<h3>{escape(choose('Header & Authentication Warnings', 'تحذيرات الترويسات والمصادقة'))}</h3>"
            f'<ul class="limitations-list">{items}</ul>'
        )

    sections.append(
        f'<section class="report-card"><h2>{escape(choose("2. Sender Identity & Authentication Results", "2. هوية المرسل ونتائج المصادقة"))}</h2>'
        f"{trust_callout}{auth_table}{identity_html}{anomalies_html}</section>"
    )

    # 4. Extracted Defanged Indicators & Skipped Offline Lookups
    ioc_parts: list[str] = []
    unchecked = [rec for rec in enrichment.records if not rec.is_verified]
    if enrichment.records:
        ioc_parts.append(
            "<p>"
            + escape(
                choose(
                    f"{len(unchecked)} of {len(enrichment.records)} extracted indicator(s) were skipped in offline mode (non-clickable, defanged):",
                    f"تم تخطّي فحص السمعة الخارجية لعدد {len(unchecked)} من أصل {len(enrichment.records)} من المؤشرات المستخرجة في وضع عدم الاتصال (جميعها معطّلة وغير قابلة للنقر):",
                )
            )
            + "</p>"
        )
        skipped_rows: list[list[str]] = []
        for rec in enrichment.records:
            type_str = AR_IOC_TYPES.get(str(rec.ioc_type), str(rec.ioc_type)) if ar else str(rec.ioc_type)
            if rec.status == LookupStatus.SKIPPED_OFFLINE:
                reason_str = choose(
                    "Skipped in offline mode (VirusTotal not queried)",
                    "تم التخطي في وضع عدم الاتصال (لم يُستعلم من VirusTotal)",
                )
            elif rec.status == LookupStatus.SKIPPED_NON_ROUTABLE:
                reason_str = choose(
                    clean_text(rec.detail or "Non-routable / reserved IP"),
                    "عنوان IP توثيقي أو خاص غير قابل للتوجيه العام (RFC 5737 / RFC 1918)",
                )
            else:
                reason_str = clean_text(rec.detail or str(rec.status))
            skipped_rows.append([
                escape(type_str),
                format_ioc_code(rec.ioc_type, rec.ioc_value),
                code_ltr(str(rec.status)),
                escape(reason_str),
            ])
        ioc_parts.append(
            render_table(
                [
                    choose("Type", "النوع"),
                    choose("Defanged Indicator", "المؤشر المعطّل"),
                    choose("Status", "الحالة"),
                    choose("Offline Note", "سبب التخطي / الملاحظة"),
                ],
                skipped_rows,
                [12, 41, 22, 25],
            )
        )
    else:
        ioc_parts.append(
            f"<p>{escape(choose('No enrichable indicators were extracted from this email.', 'لم تُستخرج مؤشرات قابلة للإثراء من هذه الرسالة.'))}</p>"
        )

    if iocs.urls:
        url_rows: list[list[str]] = []
        for link in iocs.urls:
            host_disp = (
                defang_ip(link.domain)
                if classify_ip(link.domain) is not None
                else defang_domain(link.domain)
            )
            if link.has_domain_mismatch:
                mismatch_cell = (
                    f'<span class="badge-status badge-mismatch">{escape(choose("MISMATCH", "عدم تطابق"))}</span> '
                    + escape(choose("Displays ", "يعرض "))
                    + code_ltr(defang_domain(link.anchor_domain or ""))
                )
            elif link.anchor_text:
                mismatch_cell = safe_bdi(link.anchor_text)
            else:
                mismatch_cell = "—"
            url_rows.append([
                format_ioc_code(IOCType.URL, link.url),
                code_ltr(host_disp),
                code_ltr(link.source),
                mismatch_cell,
            ])
        ioc_parts.append(
            f"<h3>{escape(choose(f'Extracted URLs ({len(iocs.urls)})', f'الروابط المستخرجة ({len(iocs.urls)})'))}</h3>"
            + render_table(
                [
                    choose("Defanged URL", "الرابط المعطّل"),
                    choose("Destination Host", "المضيف الفعلي"),
                    choose("Source", "المصدر"),
                    choose("Visible Text / Mismatch", "النص الظاهر / التطابق"),
                ],
                url_rows,
                [41, 25, 10, 24],
            )
        )

    if iocs.attachments:
        att_rows: list[list[str]] = []
        for att in iocs.attachments:
            att_rows.append([
                code_ltr(att.filename, defang=True),
                code_ltr(att.content_type),
                code_ltr(str(att.size_bytes)),
                code_ltr(att.sha256, "hash"),
            ])
        ioc_parts.append(
            f"<h3>{escape(choose(f'Attachments ({len(iocs.attachments)})', f'المرفقات ({len(iocs.attachments)})'))}</h3>"
            + render_table(
                [
                    choose("Filename", "اسم المرفق"),
                    choose("Content-Type", "النوع"),
                    choose("Bytes", "الحجم (بايت)"),
                    choose("SHA-256 Digest", "بصمة SHA-256"),
                ],
                att_rows,
                [26, 20, 12, 42],
            )
        )

    sections.append(
        f'<section class="report-card"><h2>{escape(choose("3. Extracted Indicators & Skipped Offline Checks", "3. المؤشرات المستخرجة والفحوص المتخطاة دون اتصال"))}</h2>'
        + "".join(ioc_parts)
        + "</section>"
    )

    # 5. Offline Limitations & Recommended SOC Next Steps
    if ar:
        limitations_html = [
            "نطاق التحليل الساكن والسلبي: يتم الفحص داخل الذاكرة فقط دون تشغيل المرفقات أو تتبّع تحويلات الروابط أو الاتصال بأي خوادم خارجية.",
            'محدودية وضع عدم الاتصال: تم تخطّي استعلامات السمعة عبر <bdi dir="ltr">VirusTotal API v3</bdi>؛ لذا فإن النطاقات التصيّدية الحديثة أو بصمات الملفات الخبيثة تتطلب تحققًا استخباراتيًا قبل الإفراج عن الرسالة.',
            'إجراء الفرز الموصى به: لا تنقر على الروابط ولا ترد على عنوان <bdi dir="ltr">Reply-To</bdi> في الرسائل المشبوهة؛ تحقّق من طلبات الدفع أو الحسابات عبر قناة اتصال رسمية مستقلة وموثوقة.',
        ]
    else:
        limitations_html = [
            escape(
                "Static & Passive Scope: Analysis runs strictly in memory without executing attachments, following URL redirects, or contacting remote hosts."
            ),
            escape(
                "Offline Threat-Intel Limitation: VirusTotal API v3 reputation checks were skipped (--offline). Newly registered phishing domains or malware hashes with low heuristic signals require threat-intelligence verification before release."
            ),
            escape(
                "Recommended Triage Action: Do not click links or reply to Reply-To addresses inside suspicious emails; verify payment or credential requests via a known-good out-of-band channel."
            ),
        ]
    lim_html = '<ul class="limitations-list">' + "".join(f"<li>{item}</li>" for item in limitations_html) + "</ul>"
    sections.append(
        f'<section class="report-card"><h2>{escape(choose("4. Offline Limitations & Triage Guidance", "4. قيود التحليل دون اتصال وإرشادات الفرز"))}</h2>{lim_html}</section>'
    )

    return "".join(sections)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def reply(self, code: int, data: bytes, mime: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def reply_json(self, code: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.reply(code, body, "application/json; charset=utf-8")

    def reply_error_negotiated(self, err: WebInputError, *, ar: bool) -> None:
        en_msg, ar_msg = ERROR_MESSAGES.get(err.error_code, ERROR_MESSAGES["server_error"])
        if "application/json" in (self.headers.get("Accept") or ""):
            self.reply_json(
                err.http_status,
                {
                    "ok": False,
                    "error_code": err.error_code,
                    "message": {"en": en_msg, "ar": ar_msg},
                },
            )
        else:
            msg = ar_msg if ar else en_msg
            self.reply(err.http_status, escape(msg).encode("utf-8"), "text/plain; charset=utf-8")

    def local(self) -> bool:
        port = getattr(self.server, "server_port", PORT)
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self) -> None:
        if not self.local():
            self.send_error(403)
            return
        route = urlsplit(self.path)
        if route.path == "/samples":
            self.reply_json(200, {"ok": True, "samples": list_available_samples()})
            return
        if route.path != "/":
            self.send_error(404)
            return

        samples_json = json.dumps(list_available_samples(), ensure_ascii=False)
        html_doc = (
            (ROOT / "platform.html")
            .read_text(encoding="utf-8-sig")
            .replace("/*THEME*/", STYLE)
            .replace("/*SAMPLES_JSON*/", samples_json)
        )
        self.reply(200, html_doc.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self) -> None:
        route = urlsplit(self.path)
        host = self.headers.get("Host", "")
        if not self.local() or self.headers.get("Origin") not in (None, f"http://{host}"):
            self.send_error(403)
            return
        if route.path != "/analyze":
            self.send_error(404)
            return

        qs = parse_qs(route.query)
        ar = qs.get("lang") == ["ar"]
        sample_param = qs.get("sample", [None])[0]

        try:
            if sample_param is not None:
                source_name, raw_bytes = resolve_allowlisted_sample(sample_param)
            else:
                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype not in ("message/rfc822", "application/pdf", "application/octet-stream"):
                    self.send_error(403)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise WebInputError("invalid_eml", 400) from exc
                if size <= 0:
                    raise WebInputError("empty_file", 400)
                if size > LIMIT:
                    raise WebInputError("oversized_file", 413)
                raw_hdr_name = self.headers.get("X-Filename")
                if not raw_hdr_name and ctype == "application/pdf":
                    source_name = "uploaded_document.pdf"
                else:
                    source_name = sanitize_upload_filename(raw_hdr_name)
                raw_bytes = self.rfile.read(size)

            analysis = analyze_email_bytes(raw_bytes, source_name=source_name)
            if "application/json" in (self.headers.get("Accept") or ""):
                self.reply_json(200, analysis)
            else:
                html_map = analysis["html"]
                assert isinstance(html_map, dict)
                rendered = str(html_map["ar" if ar else "en"])
                self.reply(200, rendered.encode("utf-8"), "text/html; charset=utf-8")
        except WebInputError as err:
            self.reply_error_negotiated(err, ar=ar)
        except Exception:
            self.reply_error_negotiated(WebInputError("server_error", 500), ar=ar)


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    """Create a local-only ThreadingHTTPServer instance bound to 127.0.0.1."""
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    with create_server(HOST, PORT) as server:
        print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.", flush=True)
        server.serve_forever()
