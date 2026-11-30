"""Local bilingual (English/Arabic) offline email triage workbench.

Start locally on Windows:
    .\\.venv\\Scripts\\python.exe platform_local.py
"""

from __future__ import annotations

from collections import OrderedDict
import datetime as dt
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import secrets
import sys
import threading
from urllib.parse import parse_qs, unquote, urlsplit

from phishing_analyzer.case_store import (
    CASE_ID_RE,
    CaseStore,
    CaseStoreError,
    format_iocs_csv,
    serialize_policy_snapshot,
)
from phishing_analyzer.cli import InputValidationError, _verify_looks_like_email
from phishing_analyzer.config import (
    EnvSettings,
    ScoringConfig,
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
    EmailAddress,
    EnrichmentSummary,
    IOCBundle,
    IOCType,
    ParsedEmail,
    ScoreResult,
)
from phishing_analyzer.parser import MAX_MIME_DEPTH, MAX_MIME_PARTS, parse_eml_bytes
from phishing_analyzer.pdf_parser import (
    MAX_PDF_STREAMS,
    MAX_TOTAL_INFLATE_BYTES,
    PDFValidationError,
    parse_pdf_bytes,
)
from phishing_analyzer.report import defang_free_text, redact_sensitive_strings
from phishing_analyzer.scoring import score_email

ROOT = Path(__file__).resolve().parent
SAMPLES_DIR = ROOT / "samples"
DEFAULT_DB_PATH = ROOT / ".cache" / "platform_cases.sqlite3"
HOST = "127.0.0.1"
PORT = 8765
MAX_SIZE_MB = 25.0
LIMIT = int(MAX_SIZE_MB * 1024 * 1024)
MAX_JSON_BODY_BYTES = 64 * 1024
MAX_TRANSIENT_ANALYSES = 200

_CASE_SUBROUTE_RE = re.compile(r"^/cases/(CASE-\d{8}-[0-9A-F]{8})(?:/(status|tags|notes))?$")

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
    "origin_forbidden": (
        "Cross-origin or untrusted Host request blocked. State-changing requests must originate from http://127.0.0.1.",
        "تم حظر طلب من مصدر خارجي أو مضيف غير موثوق. يجب أن تصدر طلبات التعديل من http://127.0.0.1.",
    ),
    "csrf_invalid": (
        "Missing or invalid CSRF security token. Reload the local workspace and try again.",
        "رمز الحماية CSRF مفقود أو غير صالح. أعد تحميل مساحة العمل المحلية وحاول مرة أخرى.",
    ),
    "invalid_json": (
        "Malformed JSON request payload.",
        "بنية بيانات الطلب (JSON) غير صالحة.",
    ),
    "payload_too_large": (
        "Request payload exceeds the 64 KiB metadata limit.",
        "حجم بيانات الطلب يتجاوز الحد المسموح به (64 كيبيبايت).",
    ),
    "analysis_not_found": (
        "Transient analysis result has expired or was cleared after restart. Re-analyze the file before saving.",
        "انتهت صلاحية نتيجة التحليل المؤقتة أو مُسحت بعد إعادة التشغيل. أعد تحليل الملف قبل الحفظ.",
    ),
    "case_not_found": (
        "Requested case ID was not found in the local database.",
        "لم يُعثر على معرّف القضية المطلوب في قاعدة البيانات المحلية.",
    ),
    "invalid_status": (
        "Invalid case status. Allowed values are New, In review, or Closed.",
        "حالة القضية غير صالحة. القيم المسموح بها: New أو In review أو Closed.",
    ),
    "invalid_verdict": (
        "Invalid verdict filter. Allowed values are CLEAN, SUSPICIOUS, or MALICIOUS.",
        "عامل تصفية التصنيف غير صالح. القيم المسموح بها: CLEAN أو SUSPICIOUS أو MALICIOUS.",
    ),
    "invalid_tag": (
        "Invalid tag. Enter a non-empty tag up to 40 characters.",
        "الوسم غير صالح. أدخل وسمًا غير فارغ لا يتجاوز 40 حرفًا.",
    ),
    "too_many_tags": (
        "Maximum of 20 tags per case reached.",
        "تم بلوغ الحد الأقصى البالغ 20 وسمًا للقضية الواحدة.",
    ),
    "invalid_note": (
        "Invalid note. Enter a non-empty note up to 4,000 characters.",
        "الملاحظة غير صالحة. أدخل ملاحظة غير فارغة لا تتجاوز 4000 حرف.",
    ),
    "raw_bytes_forbidden": (
        "Raw upload or attachment bytes are never persisted to the case database.",
        "لا يُسمح بحفظ الملفات الخام أو بايتات المرفقات داخل قاعدة بيانات القضايا.",
    ),
    "invalid_ioc_type": (
        "Invalid IOC type filter. Allowed values are url, domain, ip, or sha256.",
        "نوع المؤشر غير صالح. القيم المسموح بها: url أو domain أو ip أو sha256.",
    ),
    "invalid_export_format": (
        "Invalid export format. Allowed values are csv or json.",
        "تنسيق التصدير غير صالح. القيم المسموح بها: csv أو json.",
    ),
    "invalid_rule_config": (
        "Invalid scoring rule or threshold configuration. Points must be integers 0–100 and thresholds must satisfy 0 < suspicious < malicious <= 100.",
        "إعدادات القواعد أو الحدود غير صالحة. يجب أن تكون النقاط أعدادًا صحيحة بين 0 و100 وأن تحقق الحدود ‎0 < suspicious < malicious <= 100‎.",
    ),
    "invalid_settings": (
        "Invalid workspace preference value. Language must be 'en' or 'ar' and theme must be 'light' or 'dark'.",
        "قيمة إعدادات مساحة العمل غير صالحة. يجب أن تكون اللغة en أو ar والسمة light أو dark.",
    ),
    "invalid_retention": (
        "Invalid retention window. Enter an integer number of days (1–3650 to prune, or 0 to disable automatic retention).",
        "فترة الاحتفاظ غير صالحة. أدخل عدد أيام صحيحًا (من 1 إلى 3650 للحذف التلقائي، أو 0 لتعطيل الاحتفاظ الزمني).",
    ),
    "delete_confirmation_required": (
        "Explicit confirmation ('DELETE') is required before permanently removing stored case data.",
        "يلزم التأكيد الصريح ('DELETE') قبل الحذف النهائي لبيانات القضايا المحفوظة.",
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
.report-hero{border-top:5px solid #6b7882}
.report-hero.verdict-clean{border-top-color:#6b7882}
.report-hero.verdict-suspicious{border-top-color:#c2780e}
.report-hero.verdict-malicious{border-top-color:#b92c28}
.verdict-row{display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap;margin:6px 0 12px}
.verdict-badge{display:inline-flex;align-items:center;padding:6px 13px;border-radius:999px;font-weight:700;font-size:15px;border:1px solid #768491;background:#e9eef2;color:#344452}
.verdict-clean .verdict-badge{background:#e9eef2;color:#344452;border-color:#768491}
.verdict-suspicious .verdict-badge{background:#fef3df;color:#7a4400;border-color:#c8882a}
.verdict-malicious .verdict-badge{background:#fde8e8;color:#821815;border-color:#cf6663}
.score-box{font-size:28px;font-weight:700;color:#123438;line-height:1.15}
.score-sub{font-size:13px;color:#46615f;margin-top:4px}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin:12px 0;padding:12px;background:#f7faf9;border:1px solid #dce7e4;border-radius:8px;font-size:14px}
.meta-item span{display:block;font-size:12px;color:#4c6765;margin-bottom:2px}
.callout{padding:11px 14px;border-radius:8px;margin:10px 0;font-size:14px}
.callout-offline{background:#edf4f8;border-inline-start:4px solid #23619c;color:#143554}
.callout-warn{background:#fff8e8;border-inline-start:4px solid #b56c05;color:#5e3700}
.callout-danger{background:#fdf0ef;border-inline-start:4px solid #b92c28;color:#6e1715}
.callout-ok{background:#e8f5ee;border-inline-start:4px solid #236b4e;color:#13422e}
table{border-collapse:collapse;width:100%;table-layout:fixed;margin:8px 0;font-size:14px}
th,td{text-align:start;vertical-align:top;padding:8px 9px;border-bottom:1px solid #dce5e2;overflow-wrap:anywhere;word-break:break-word}
th{background:#f4f8f7;color:#16383c;font-weight:600;border-bottom:2px solid #c5d5d1}
code.ltr{direction:ltr;unicode-bidi:isolate;display:inline-block;max-width:100%;text-align:left;font-family:Consolas,'Courier New',monospace;font-size:.88em;background:#f1f5f4;color:#132f33;border:1px solid #c6d5d0;padding:2px 6px;border-radius:4px;overflow-wrap:anywhere;word-break:normal}
code.ltr.hash,code.ltr.url-ioc{word-break:break-all}
.evidence-text{unicode-bidi:isolate;font-family:Consolas,'Courier New',monospace;font-size:.9em;white-space:pre-wrap;overflow-wrap:anywhere}
.rule-id{display:inline-block;margin-top:3px;font-size:12px;color:#42605d}
.badge-status{display:inline-block;padding:2px 8px;border-radius:5px;font-size:12px;font-weight:600;border:1px solid transparent}
.badge-unverified{background:#fff3d6;color:#6e3f00;border-color:#d49b38}
.badge-verified{background:#e3f3ec;color:#144d36;border-color:#74b59a}
.badge-mismatch{background:#fde8e8;color:#821815;border-color:#cf6663}
.badge-neutral{background:#e9eef2;color:#344452;border-color:#768491}
.kv-list{margin:8px 0;padding:0;list-style:none;font-size:14px}
.kv-list li{padding:5px 0;border-bottom:1px dashed #c8d6d2}
.kv-list li:last-child{border-bottom:0}
.chip-list{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0;padding:0;list-style:none}
.limitations-list{margin:8px 0;padding-inline-start:20px;font-size:14px}
.limitations-list li{margin:5px 0}
small{color:#46615f}
@page{size:A4 portrait;margin:11mm 13mm}
@media print{
  header,.hero-intro,.panel,#status,#report-toolbar,#session-switcher,#dashboard-view,#analysis-view,#cases-view,#iocs-view,#rules-view,#settings-view,.no-print{display:none!important}
  body:not([data-route="reports"]) #result-view{display:block!important}
  body:not([data-route="reports"]) #reports-view{display:none!important}
  body[data-route="reports"] #result-view{display:none!important}
  body[data-route="reports"] #reports-view{display:block!important}
  html,body{background:#fff!important;color:#111!important;font-size:9.5pt;line-height:1.38;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  main{max-width:none!important;width:100%!important;margin:0!important;padding:0!important}
  section.report-card{background:#fff!important;color:#111!important;border:1px solid #cfd8d6!important;border-radius:6px!important;padding:10px 12px!important;margin:0 0 8px 0!important;box-shadow:none!important}
  .score-box,h1,h2,h3{color:#111!important}
  .score-box{font-size:18pt}
  .score-sub,.meta-item span,.rule-id,small{color:#3d5250!important}
  .meta-grid{background:#f7faf9!important;border:1px solid #cfd8d6!important;margin:8px 0;padding:8px 10px;gap:8px}
  .callout{padding:8px 11px;margin:7px 0;font-size:9pt}
  .callout-offline{background:#edf4f8!important;color:#143554!important;border-inline-start-color:#23619c!important}
  .callout-warn{background:#fff8e8!important;color:#5e3700!important;border-inline-start-color:#b56c05!important}
  .callout-danger{background:#fdf0ef!important;color:#6e1715!important;border-inline-start-color:#b92c28!important}
  .callout-ok{background:#e8f5ee!important;color:#13422e!important;border-inline-start-color:#236b4e!important}
  .verdict-clean .verdict-badge,.badge-neutral{background:#e9eef2!important;color:#344452!important;border-color:#768491!important}
  .verdict-suspicious .verdict-badge,.badge-unverified{background:#fef3df!important;color:#6e3f00!important;border-color:#c8882a!important}
  .verdict-malicious .verdict-badge,.badge-mismatch{background:#fde8e8!important;color:#821815!important;border-color:#cf6663!important}
  .badge-verified{background:#e3f3ec!important;color:#144d36!important;border-color:#74b59a!important}
  .gauge-track{stroke:#cfd8d6!important}
  h2{font-size:12.5pt;margin:0 0 5px;break-after:avoid;page-break-after:avoid}
  h3{font-size:10.2pt;margin:8px 0 4px;break-after:avoid;page-break-after:avoid}
  table{font-size:8.6pt;table-layout:fixed;width:100%;margin:5px 0}
  th{background:#f4f8f7!important;color:#16383c!important;border-bottom:2px solid #c5d5d1!important}
  td{color:#111!important;border-bottom:1px solid #dce5e2!important}
  th,td{padding:4px 6px}
  code.ltr{font-size:8pt;background:#f4f6f6!important;color:#111!important;border:1px solid #d4dddc!important;padding:1px 4px}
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


def _clean_text(val: object, secrets: tuple[str, ...], *, defang: bool = True) -> str:
    """Normalize whitespace, optionally defang indicators, and scrub any secrets without HTML-escaping."""
    compact = " ".join(str(val).split())
    processed = defang_free_text(compact) if defang else compact
    return redact_sensitive_strings(processed, secrets)


def _defang_ioc_value(ioc_type: IOCType, ioc_val: str, secrets: tuple[str, ...]) -> str:
    if ioc_type == IOCType.URL:
        return _clean_text(defang_url(ioc_val), secrets, defang=True)
    if ioc_type == IOCType.DOMAIN:
        return _clean_text(defang_domain(ioc_val), secrets, defang=False)
    if ioc_type == IOCType.IP:
        return _clean_text(defang_ip(ioc_val), secrets, defang=False)
    return _clean_text(ioc_val, secrets, defang=False)


def _serialize_email_address(
    addr: EmailAddress | None, secrets: tuple[str, ...]
) -> dict[str, str] | None:
    if addr is None:
        return None
    return {
        "display_name": _clean_text(addr.display_name, secrets) if addr.display_name else "",
        "address_defanged": (
            _clean_text(defang_email(addr.address), secrets, defang=False) if addr.address else ""
        ),
        "domain_defanged": (
            _clean_text(defang_domain(addr.domain), secrets, defang=False) if addr.domain else ""
        ),
        "raw_defanged": _clean_text(addr.raw, secrets) if addr.raw else "",
    }


SUPPORTED_SOURCE_FORMATS: frozenset[str] = frozenset({"eml", "pdf"})


def resolve_parser_format(parsed_email: ParsedEmail) -> str:
    """Derive normalized input format strictly from parser output, never defaulting to 'eml'."""
    raw_fmt = (parsed_email.source_format or "").strip().lower()
    if raw_fmt in SUPPORTED_SOURCE_FORMATS:
        if raw_fmt == "eml" and parsed_email.is_pdf_document:
            return "unknown"
        if raw_fmt == "pdf" and not parsed_email.is_pdf_document:
            return "pdf"
        return raw_fmt
    if parsed_email.source_format is None and parsed_email.is_pdf_document:
        return "pdf"
    return "unknown"


def build_structured_evidence(
    parsed_email: ParsedEmail,
    iocs: IOCBundle,
    enrichment: EnrichmentSummary,
    score_result: ScoreResult,
    *,
    source_name: str,
    analyzed_at_str: str,
    max_score: int = 100,
    secrets: tuple[str, ...] = (),
) -> dict[str, object]:
    """Serialize analysis results into a hostile-input-safe, defanged structured evidence dict."""
    hdrs = parsed_email.headers
    auth = hdrs.auth_results
    resolved_format = resolve_parser_format(parsed_email)
    safe_source_name = _clean_text(source_name, secrets, defang=False)

    if resolved_format == "pdf":
        header_source = "printed_pdf_text"
        trust_status = "not_applicable_pdf"
        auth_present = False
        auth_verified = False
    elif resolved_format == "eml":
        header_source = "rfc5322_headers"
        trust_status = str(auth.trust_status)
        auth_present = True
        auth_verified = bool(auth.is_verified)
    else:
        header_source = "unknown"
        trust_status = "unknown_format"
        auth_present = False
        auth_verified = False

    return {
        "ok": True,
        "filename": safe_source_name,
        "source_format": resolved_format,
        "analyzed_at": analyzed_at_str,
        "verdict": str(score_result.verdict),
        "verdict_label": _clean_text(score_result.verdict_label, secrets),
        "score": score_result.score,
        "max_score": max_score,
        "raw_score": score_result.raw_score,
        "thresholds": {
            "suspicious": score_result.suspicious_threshold,
            "malicious": score_result.malicious_threshold,
        },
        "is_capped": score_result.raw_score > score_result.score,
        "is_overridden": score_result.is_overridden,
        "override_reasons": [_clean_text(reason, secrets) for reason in score_result.override_reasons],
        "verdict_qualifiers": [_clean_text(qual, secrets) for qual in score_result.verdict_qualifiers],
        "completeness": str(enrichment.completeness),
        "triggered_rules": [
            {
                "rule_id": hit.rule_id,
                "category": hit.category,
                "category_ar": AR_CATEGORIES.get(hit.category, hit.category),
                "points": hit.points,
                "name_en": hit.description,
                "name_ar": AR_RULES.get(hit.rule_id, hit.description),
                "evidence": _clean_text(hit.evidence, secrets),
            }
            for hit in score_result.triggered_rules
        ],
        "headers": {
            "header_source": header_source,
            "is_pdf_document": resolved_format == "pdf",
            "from_addr": _serialize_email_address(hdrs.from_addr, secrets),
            "reply_to": _serialize_email_address(hdrs.reply_to, secrets),
            "return_path": _serialize_email_address(hdrs.return_path, secrets),
            "to_addrs": [
                serialized
                for addr in hdrs.to_addrs
                if (serialized := _serialize_email_address(addr, secrets)) is not None
            ],
            "subject": _clean_text(hdrs.subject, secrets) if hdrs.subject else None,
            "date": _clean_text(hdrs.date, secrets, defang=False) if hdrs.date else None,
            "message_id": _clean_text(hdrs.message_id, secrets) if hdrs.message_id else None,
            "has_duplicate_from": hdrs.has_duplicate_from,
            "received_chain": [
                {
                    "hop_index": hop.hop_index,
                    "from_host": (
                        _clean_text(defang_domain(hop.from_host), secrets, defang=False)
                        if hop.from_host
                        else None
                    ),
                    "by_host": (
                        _clean_text(defang_domain(hop.by_host), secrets, defang=False)
                        if hop.by_host
                        else None
                    ),
                    "ip_defanged": (
                        _clean_text(defang_ip(hop.ip), secrets, defang=False) if hop.ip else None
                    ),
                    "timestamp": (
                        _clean_text(hop.timestamp, secrets, defang=False) if hop.timestamp else None
                    ),
                }
                for hop in hdrs.received_chain
            ],
            "anomalies": [_clean_text(anomaly, secrets) for anomaly in hdrs.anomalies],
        },
        "authentication": {
            "present_in_format": auth_present,
            "trust_status": trust_status,
            "is_verified": auth_verified,
            "authserv_id_defanged": (
                _clean_text(defang_domain(auth.authserv_id), secrets, defang=False)
                if auth.authserv_id
                else None
            ),
            "trusted_authserv_id_defanged": (
                _clean_text(defang_domain(auth.trusted_authserv_id), secrets, defang=False)
                if auth.trusted_authserv_id
                else None
            ),
            "spf": auth.spf,
            "dkim": auth.dkim,
            "dmarc": auth.dmarc,
            "has_conflicting_results": auth.has_conflicting_results,
            "conflicts": [_clean_text(conflict, secrets) for conflict in auth.conflicts],
        },
        "iocs": {
            "total_count": iocs.total_count,
            "urls": [
                {
                    "url_defanged": _defang_ioc_value(IOCType.URL, link.url, secrets),
                    "host_defanged": (
                        _clean_text(defang_ip(link.domain), secrets, defang=False)
                        if classify_ip(link.domain) is not None
                        else _clean_text(defang_domain(link.domain), secrets, defang=False)
                    ),
                    "scheme": link.scheme,
                    "source": _clean_text(link.source, secrets, defang=False),
                    "anchor_text": (
                        _clean_text(link.anchor_text, secrets) if link.anchor_text else None
                    ),
                    "anchor_domain_defanged": (
                        _clean_text(defang_domain(link.anchor_domain), secrets, defang=False)
                        if link.anchor_domain
                        else None
                    ),
                    "has_domain_mismatch": link.has_domain_mismatch,
                    "is_punycode": link.is_punycode,
                }
                for link in iocs.urls
            ],
            "domains": [
                _clean_text(defang_domain(domain), secrets, defang=False) for domain in iocs.domains
            ],
            "ips": [
                {
                    "ip_defanged": _clean_text(defang_ip(ip_obj.ip), secrets, defang=False),
                    "version": ip_obj.version,
                    "is_routable": ip_obj.is_routable,
                    "reason_non_routable": (
                        _clean_text(ip_obj.reason_non_routable, secrets)
                        if ip_obj.reason_non_routable
                        else None
                    ),
                    "source": _clean_text(ip_obj.source, secrets, defang=False),
                }
                for ip_obj in iocs.ips
            ],
            "attachments": [
                {
                    "filename": _clean_text(att.filename, secrets, defang=False),
                    "original_filename": (
                        _clean_text(att.original_filename, secrets, defang=False)
                        if att.original_filename
                        else None
                    ),
                    "content_type": _clean_text(att.content_type, secrets, defang=False),
                    "size_bytes": att.size_bytes,
                    "sha256": att.sha256,
                    "extensions": list(att.extensions),
                }
                for att in iocs.attachments
            ],
        },
        "skipped_checks": {
            "completeness": str(enrichment.completeness),
            "reason": _clean_text(enrichment.reason, secrets) if enrichment.reason else None,
            "unverified_count": enrichment.unverified_count,
            "total_count": len(enrichment.records),
            "records": [
                {
                    "ioc_type": str(rec.ioc_type),
                    "ioc_type_ar": AR_IOC_TYPES.get(str(rec.ioc_type), str(rec.ioc_type)),
                    "ioc_defanged": _defang_ioc_value(rec.ioc_type, rec.ioc_value, secrets),
                    "status": str(rec.status),
                    "is_verified": rec.is_verified,
                    "detail": _clean_text(rec.detail, secrets) if rec.detail else None,
                }
                for rec in enrichment.records
            ],
        },
        "limitations": {
            "offline_only": True,
            "is_truncated": parsed_email.is_truncated,
            "truncation_reasons": [
                _clean_text(reason, secrets) for reason in parsed_email.truncation_reasons
            ],
            "max_upload_bytes": LIMIT,
            "max_mime_parts": MAX_MIME_PARTS,
            "max_mime_depth": MAX_MIME_DEPTH,
            "max_pdf_streams": MAX_PDF_STREAMS,
            "max_pdf_inflate_bytes": MAX_TOTAL_INFLATE_BYTES,
        },
    }


def analyze_email_bytes_with_policy(
    raw: bytes,
    *,
    source_name: str = "uploaded_email.eml",
    analyzed_at: dt.datetime | None = None,
    config: ScoringConfig | None = None,
    env: EnvSettings | None = None,
) -> tuple[dict[str, object], tuple[str, str, dict[str, object]]]:
    """Run the offline analyzer pipeline and return `(structured_evidence, policy_snapshot_tuple)`."""
    if not raw or not raw.strip():
        raise WebInputError("empty_file", 400)
    if len(raw) > LIMIT:
        raise WebInputError("oversized_file", 413)

    lower_name = source_name.lower()
    is_pdf = lower_name.endswith(".pdf")
    is_eml = lower_name.endswith(".eml")
    if not (is_eml or is_pdf):
        raise WebInputError("invalid_extension", 400)

    active_env = env if env is not None else load_env_settings(ROOT / ".env")
    active_config = config if config is not None else load_scoring_config(ROOT / "config/scoring_rules.toml")
    secrets_tuple = (active_env.vt_api_key,) if active_env.vt_api_key else ()
    trusted_ids = resolve_trusted_authserv_ids(active_env, active_config)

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
        parsed_email = parse_eml_bytes(raw, trusted_authserv_ids=trusted_ids or None)

    iocs = extract_iocs(parsed_email)
    enrichment = enrich_iocs(iocs, active_env, offline=True)
    score_result = score_email(parsed_email, iocs, enrichment, active_config)

    ts = (analyzed_at or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
    analyzed_at_str = ts.strftime("%Y-%m-%d %H:%M:%S UTC (+00:00)")

    evidence = build_structured_evidence(
        parsed_email,
        iocs,
        enrichment,
        score_result,
        source_name=source_name,
        analyzed_at_str=analyzed_at_str,
        max_score=active_config.thresholds.max_score,
        secrets=secrets_tuple,
    )
    policy_tuple = serialize_policy_snapshot(active_config, trusted_authserv_ids=trusted_ids)
    return evidence, policy_tuple


def analyze_email_bytes(
    raw: bytes,
    *,
    source_name: str = "uploaded_email.eml",
    analyzed_at: dt.datetime | None = None,
    config: ScoringConfig | None = None,
    env: EnvSettings | None = None,
) -> dict[str, object]:
    """Run the offline analyzer pipeline on raw .eml or .pdf bytes and return structured evidence."""
    evidence, _policy = analyze_email_bytes_with_policy(
        raw,
        source_name=source_name,
        analyzed_at=analyzed_at,
        config=config,
        env=env,
    )
    return evidence


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    @property
    def app_server(self) -> LocalHTTPServer:
        assert isinstance(self.server, LocalHTTPServer)
        return self.server

    def reply(
        self,
        code: int,
        data: bytes,
        mime: str,
        *,
        download_filename: str | None = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if download_filename:
            safe_disp = "".join(ch for ch in download_filename if ch.isalnum() or ch in ("-", "_", "."))
            self.send_header("Content-Disposition", f'attachment; filename="{safe_disp}"')
        self.send_header("Content-Length", str(len(data)))
        if getattr(self, "close_connection", False):
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def reply_json(self, code: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.reply(code, body, "application/json; charset=utf-8")

    def reply_error_negotiated(self, err: WebInputError | CaseStoreError, *, ar: bool) -> None:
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

    def _drain_small_body_for_clean_close(self) -> None:
        """Drain bounded <=64 KiB request bodies before closing rejected sockets so Winsock avoids TCP RST."""
        if self.headers.get("Transfer-Encoding") is not None:
            return
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return
        try:
            size = int(raw_len)
        except ValueError:
            return
        if 0 < size <= MAX_JSON_BODY_BYTES:
            try:
                self.rfile.read(size)
            except OSError:
                pass

    def _verify_mutation_security(self) -> None:
        """Enforce strict local Host, explicit matching Origin, Sec-Fetch-Site, and CSRF token."""
        if not self.local():
            self._drain_small_body_for_clean_close()
            self.close_connection = True
            raise WebInputError("origin_forbidden", 403)
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if origin != f"http://{host}":
            self._drain_small_body_for_clean_close()
            self.close_connection = True
            raise WebInputError("origin_forbidden", 403)
        sec_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_site and sec_site != "same-origin":
            self._drain_small_body_for_clean_close()
            self.close_connection = True
            raise WebInputError("origin_forbidden", 403)
        provided_csrf = self.headers.get("X-CSRF-Token") or ""
        if not provided_csrf or not hmac.compare_digest(provided_csrf, self.app_server.csrf_token):
            self._drain_small_body_for_clean_close()
            self.close_connection = True
            raise WebInputError("csrf_invalid", 403)

    def _read_bounded_json(self) -> dict[str, object]:
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self.close_connection = True
            raise WebInputError("invalid_json", 400)
        if self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            raise WebInputError("invalid_json", 400)
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self.close_connection = True
            raise WebInputError("invalid_json", 400)
        try:
            size = int(raw_len)
        except ValueError as exc:
            self.close_connection = True
            raise WebInputError("invalid_json", 400) from exc
        if size <= 0:
            self.close_connection = True
            raise WebInputError("invalid_json", 400)
        if size > MAX_JSON_BODY_BYTES:
            self.close_connection = True
            raise WebInputError("payload_too_large", 413)
        raw_body = self.rfile.read(size)
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise WebInputError("invalid_json", 400) from exc
        if not isinstance(parsed, dict):
            raise WebInputError("invalid_json", 400)
        return parsed

    def _configured_secrets(self) -> tuple[str, ...]:
        env = load_env_settings(ROOT / ".env")
        return (env.vt_api_key,) if env.vt_api_key else ()

    def _base_config_and_trusted_ids(self) -> tuple[EnvSettings, ScoringConfig, tuple[str, ...]]:
        env = load_env_settings(ROOT / ".env")
        base_cfg = load_scoring_config(ROOT / "config/scoring_rules.toml")
        trusted_ids = resolve_trusted_authserv_ids(env, base_cfg)
        return env, base_cfg, trusted_ids

    def do_GET(self) -> None:
        if not self.local():
            self.send_error(403)
            return
        host = self.headers.get("Host", "")
        if self.headers.get("Origin") not in (None, f"http://{host}"):
            self.send_error(403)
            return

        route = urlsplit(self.path)
        qs = parse_qs(route.query)
        ar = qs.get("lang") == ["ar"]

        try:
            if route.path == "/samples":
                self.reply_json(200, {"ok": True, "samples": list_available_samples()})
                return
            if route.path == "/session":
                self.reply_json(200, {"ok": True, "csrf_token": self.app_server.csrf_token})
                return
            if route.path == "/dashboard":
                summary = self.app_server.case_store.get_dashboard_summary()
                self.reply_json(200, {"ok": True, **summary})
                return
            if route.path == "/rules":
                _env, base_cfg, trusted_ids = self._base_config_and_trusted_ids()
                rules_state = self.app_server.case_store.get_rules_state(
                    base_cfg,
                    trusted_authserv_ids=trusted_ids,
                    rule_labels_ar=AR_RULES,
                    category_labels_ar=AR_CATEGORIES,
                )
                self.reply_json(200, {"ok": True, **rules_state})
                return
            if route.path == "/settings":
                settings_state = self.app_server.case_store.get_settings_state()
                self.reply_json(200, {"ok": True, **settings_state})
                return
            if route.path == "/settings/retention-preview":
                raw_days = qs.get("days", [""])[0].strip()
                if not raw_days:
                    raise CaseStoreError("invalid_retention", 400)
                try:
                    days_int = int(raw_days)
                except ValueError as exc:
                    raise CaseStoreError("invalid_retention", 400) from exc
                preview = self.app_server.case_store.preview_retention(days_int)
                self.reply_json(200, {"ok": True, **preview})
                return
            if route.path == "/iocs":
                inv = self.app_server.case_store.list_iocs(
                    query=qs.get("q", [""])[0],
                    ioc_type=qs.get("type", [""])[0],
                )
                self.reply_json(200, {"ok": True, **inv})
                return
            if route.path == "/iocs/export":
                fmt = qs.get("format", ["csv"])[0].strip().lower()
                if fmt not in ("csv", "json"):
                    raise WebInputError("invalid_export_format", 400)
                q_val = qs.get("q", [""])[0]
                tp_val = qs.get("type", [""])[0]
                inv = self.app_server.case_store.list_iocs(query=q_val, ioc_type=tp_val)
                if fmt == "csv":
                    items_list = inv["items"]
                    assert isinstance(items_list, list)
                    csv_bytes = format_iocs_csv(items_list).encode("utf-8")
                    self.reply(
                        200,
                        csv_bytes,
                        "text/csv; charset=utf-8",
                        download_filename="phishing_triage_iocs.csv",
                    )
                    return
                export_json = {
                    "ok": True,
                    "schema_version": "1.0",
                    "exported_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC (+00:00)"),
                    "filters": {"q": q_val.strip(), "type": tp_val.strip().lower()},
                    **inv,
                }
                self.reply(
                    200,
                    json.dumps(export_json, indent=2, ensure_ascii=False).encode("utf-8"),
                    "application/json; charset=utf-8",
                    download_filename="phishing_triage_iocs.json",
                )
                return
            if route.path == "/cases":
                listing = self.app_server.case_store.list_cases(
                    query=qs.get("q", [""])[0],
                    status=qs.get("status", [""])[0],
                    verdict=qs.get("verdict", [""])[0],
                    tag=qs.get("tag", [""])[0],
                )
                self.reply_json(200, {"ok": True, **listing})
                return
            if route.path.startswith("/cases/"):
                tail = unquote(route.path.removeprefix("/cases/")).strip("/")
                if tail.endswith("/export"):
                    case_id = tail.removesuffix("/export").strip("/")
                    if not CASE_ID_RE.match(case_id):
                        raise CaseStoreError("case_not_found", 404)
                    fmt = qs.get("format", ["json"])[0].strip().lower()
                    if fmt != "json":
                        raise WebInputError("invalid_export_format", 400)
                    snapshot = self.app_server.case_store.export_case_snapshot(case_id)
                    self.reply(
                        200,
                        json.dumps(snapshot, indent=2, ensure_ascii=False).encode("utf-8"),
                        "application/json; charset=utf-8",
                        download_filename=f"{case_id}_report.json",
                    )
                    return
                case_id = tail
                if not CASE_ID_RE.match(case_id):
                    raise CaseStoreError("case_not_found", 404)
                detail = self.app_server.case_store.get_case(case_id)
                self.reply_json(200, {"ok": True, "case": detail})
                return
            if route.path != "/":
                self.send_error(404)
                return

            samples_json = json.dumps(list_available_samples(), ensure_ascii=False)
            csrf_json = json.dumps(self.app_server.csrf_token)
            cur_settings = self.app_server.case_store.get_settings_state()
            initial_settings_json = json.dumps(
                {
                    "language": cur_settings["language"],
                    "theme": cur_settings["theme"],
                    "retention_days": cur_settings["retention_days"],
                },
                ensure_ascii=False,
            )
            html_doc = (
                (ROOT / "platform.html")
                .read_text(encoding="utf-8-sig")
                .replace("/*THEME*/", STYLE)
                .replace("/*SAMPLES_JSON*/", samples_json)
                .replace("/*CSRF_TOKEN*/", csrf_json)
                .replace("/*INITIAL_SETTINGS_JSON*/", initial_settings_json)
            )
            self.reply(200, html_doc.encode("utf-8"), "text/html; charset=utf-8")
        except (WebInputError, CaseStoreError) as err:
            self.reply_error_negotiated(err, ar=ar)
        except Exception:
            self.reply_error_negotiated(WebInputError("server_error", 500), ar=ar)

    def do_POST(self) -> None:
        route = urlsplit(self.path)
        qs = parse_qs(route.query)
        ar = qs.get("lang") == ["ar"]

        # 0. Phase 5 persistent mutation routes (/rules, /settings) — same-origin + CSRF enforced
        if route.path in ("/rules", "/rules/reset", "/settings", "/settings/retention", "/settings/delete"):
            try:
                self._verify_mutation_security()
                payload = self._read_bounded_json()
                store = self.app_server.case_store
                _env, base_cfg, trusted_ids = self._base_config_and_trusted_ids()
                label_kwargs = {
                    "trusted_authserv_ids": trusted_ids,
                    "rule_labels_ar": AR_RULES,
                    "category_labels_ar": AR_CATEGORIES,
                }
                if route.path == "/rules":
                    state = store.save_rules_policy(base_cfg, payload, **label_kwargs)
                    self.reply_json(200, {"ok": True, **state})
                    return
                if route.path == "/rules/reset":
                    if payload.get("confirm") is not True:
                        raise CaseStoreError("invalid_rule_config", 400)
                    state = store.reset_rules_policy(base_cfg, **label_kwargs)
                    self.reply_json(200, {"ok": True, **state})
                    return
                if route.path == "/settings":
                    state = store.update_preferences(
                        language=payload.get("language"),
                        theme=payload.get("theme"),
                        retention_days=payload.get("retention_days"),
                    )
                    self.reply_json(200, {"ok": True, **state})
                    return
                if route.path == "/settings/retention":
                    result = store.apply_retention(payload.get("retention_days"))
                    self.reply_json(200, {"ok": True, **result})
                    return
                if route.path == "/settings/delete":
                    reset_rules = payload.get("reset_rules", False)
                    result = store.delete_stored_data(
                        confirm_token=payload.get("confirm"),
                        reset_rules=reset_rules if isinstance(reset_rules, bool) else None,  # type: ignore[arg-type]
                        base_config=base_cfg,
                        trusted_authserv_ids=trusted_ids,
                    )
                    self.reply_json(200, {"ok": True, **result})
                    return
            except (WebInputError, CaseStoreError) as err:
                self.reply_error_negotiated(err, ar=ar)
            except Exception:
                self.reply_error_negotiated(WebInputError("server_error", 500), ar=ar)
            return

        # 1. Persistent SQLite mutation routes (/cases and /cases/<id>/...)
        if route.path == "/cases" or route.path.startswith("/cases/"):
            try:
                self._verify_mutation_security()
                payload = self._read_bounded_json()

                if route.path == "/cases":
                    analysis_id = str(payload.get("analysis_id") or "").strip()
                    idem_raw = str(payload.get("idempotency_key") or analysis_id).strip()
                    if not analysis_id:
                        raise WebInputError("invalid_json", 400)

                    # Check SQLite idempotency key first so retries succeed even after restart
                    if idem_raw:
                        existing = self.app_server.case_store.get_by_idempotency_key(idem_raw)
                        if existing is not None:
                            self.reply_json(
                                200,
                                {
                                    "ok": True,
                                    "created": False,
                                    "deduplicated": True,
                                    "case": existing,
                                },
                            )
                            return

                    transient = self.app_server.get_transient_analysis(analysis_id)
                    if transient is None:
                        raise WebInputError("analysis_not_found", 404)
                    evidence, policy_tuple = transient
                    created, saved = self.app_server.case_store.save_case(
                        evidence,
                        policy_tuple,
                        idempotency_key=idem_raw or analysis_id,
                    )
                    self.reply_json(
                        201 if created else 200,
                        {
                            "ok": True,
                            "created": created,
                            "deduplicated": not created,
                            "case": saved,
                        },
                    )
                    return

                m = _CASE_SUBROUTE_RE.match(route.path)
                if m is None or m.group(2) is None:
                    self.close_connection = True
                    self.send_error(404)
                    return
                case_id, action_kind = m.group(1), m.group(2)
                if action_kind == "status":
                    status_val = str(payload.get("status") or "")
                    updated = self.app_server.case_store.update_status(case_id, status_val)
                    self.reply_json(200, {"ok": True, "case": updated})
                    return
                if action_kind == "tags":
                    tag_val = str(payload.get("tag") or "")
                    tag_action = str(payload.get("action") or "add")
                    updated = self.app_server.case_store.update_tag(
                        case_id,
                        tag_val,
                        action=tag_action,
                        secrets_to_redact=self._configured_secrets(),
                    )
                    self.reply_json(200, {"ok": True, "case": updated})
                    return
                if action_kind == "notes":
                    note_val = str(payload.get("note") or "")
                    note_obj, updated = self.app_server.case_store.add_note(
                        case_id,
                        note_val,
                        secrets_to_redact=self._configured_secrets(),
                    )
                    self.reply_json(201, {"ok": True, "note": note_obj, "case": updated})
                    return
            except (WebInputError, CaseStoreError) as err:
                self.reply_error_negotiated(err, ar=ar)
            except Exception:
                self.reply_error_negotiated(WebInputError("server_error", 500), ar=ar)
            return

        # 2. Stateless transient analysis route (/analyze)
        host = self.headers.get("Host", "")
        if not self.local() or self.headers.get("Origin") not in (None, f"http://{host}"):
            self.close_connection = True
            self.send_error(403)
            return
        if route.path != "/analyze":
            self.close_connection = True
            self.send_error(404)
            return

        sample_param = qs.get("sample", [None])[0]
        try:
            if sample_param is not None:
                source_name, raw_bytes = resolve_allowlisted_sample(sample_param)
            else:
                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype not in ("message/rfc822", "application/pdf", "application/octet-stream"):
                    self.close_connection = True
                    self.send_error(403)
                    return
                if self.headers.get("Transfer-Encoding") is not None:
                    self.close_connection = True
                    raise WebInputError("invalid_eml", 400)
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self.close_connection = True
                    raise WebInputError("empty_file", 400)
                try:
                    size = int(raw_len)
                except ValueError as exc:
                    self.close_connection = True
                    raise WebInputError("invalid_eml", 400) from exc
                if size <= 0:
                    self.close_connection = True
                    raise WebInputError("empty_file", 400)
                if size > LIMIT:
                    self.close_connection = True
                    raise WebInputError("oversized_file", 413)
                raw_hdr_name = self.headers.get("X-Filename")
                if not raw_hdr_name and ctype == "application/pdf":
                    source_name = "uploaded_document.pdf"
                else:
                    source_name = sanitize_upload_filename(raw_hdr_name)
                raw_bytes = self.rfile.read(size)

            env_now, base_cfg_now, trusted_now = self._base_config_and_trusted_ids()
            effective_cfg, _pol, _rev = self.app_server.case_store.ensure_active_scoring_config(
                base_cfg_now, trusted_authserv_ids=trusted_now
            )
            analysis, policy_tuple = analyze_email_bytes_with_policy(
                raw_bytes, source_name=source_name, config=effective_cfg, env=env_now
            )
            analysis_id = self.app_server.remember_transient_analysis(analysis, policy_tuple)
            response_payload = {**analysis, "analysis_id": analysis_id}
            self.reply_json(200, response_payload)
        except WebInputError as err:
            self.reply_error_negotiated(err, ar=ar)
        except Exception:
            self.reply_error_negotiated(WebInputError("server_error", 500), ar=ar)


class LocalHTTPServer(ThreadingHTTPServer):
    """Loopback-only ThreadingHTTPServer holding CaseStore, CSRF token, and transient RAM cache."""

    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        db_path: Path,
    ) -> None:
        if server_address[0] != "127.0.0.1":
            raise ValueError(
                f"Refusing to bind local triage server to {server_address[0]!r}; only '127.0.0.1' is permitted."
            )
        self.case_store = CaseStore(db_path)
        self.csrf_token = secrets.token_urlsafe(32)
        self._transient_lock = threading.Lock()
        self._transient_analyses: OrderedDict[
            str, tuple[dict[str, object], tuple[str, str, dict[str, object]]]
        ] = OrderedDict()
        super().__init__(server_address, RequestHandlerClass)

    def remember_transient_analysis(
        self,
        evidence: dict[str, object],
        policy_tuple: tuple[str, str, dict[str, object]],
    ) -> str:
        analysis_id = f"anl_{secrets.token_hex(12)}"
        stored_copy = json.loads(json.dumps(evidence, ensure_ascii=False))
        with self._transient_lock:
            self._transient_analyses[analysis_id] = (stored_copy, policy_tuple)
            while len(self._transient_analyses) > MAX_TRANSIENT_ANALYSES:
                self._transient_analyses.popitem(last=False)
        return analysis_id

    def get_transient_analysis(
        self, analysis_id: str
    ) -> tuple[dict[str, object], tuple[str, str, dict[str, object]]] | None:
        with self._transient_lock:
            entry = self._transient_analyses.get(analysis_id)
            if entry is None:
                return None
            self._transient_analyses.move_to_end(analysis_id)
            return entry


def create_server(
    host: str = HOST,
    port: int = PORT,
    *,
    db_path: Path | str | None = None,
) -> LocalHTTPServer:
    """Create a local-only ThreadingHTTPServer bound strictly to 127.0.0.1."""
    if host != "127.0.0.1":
        raise ValueError(
            f"Refusing to bind local triage server to {host!r}; only '127.0.0.1' is permitted."
        )
    resolved_db = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    return LocalHTTPServer((host, port), Handler, db_path=resolved_db)


if __name__ == "__main__":
    with create_server(HOST, PORT) as server:
        print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.", flush=True)
        server.serve_forever()
