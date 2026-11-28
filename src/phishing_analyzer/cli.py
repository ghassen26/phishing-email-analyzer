"""Command-line interface for phishing-email-analyzer.

Exit Codes
----------
- `0` (`EXIT_OK`): Triage completed and Markdown report written (verdict is inside the report).
- `2` (`EXIT_USAGE_OR_OUTPUT_EXISTS`): Invalid CLI options or output file exists without `--force`.
- `3` (`EXIT_INPUT_ERROR`): Input `.eml` file is missing, empty, oversized, unreadable, or not a
  valid RFC 5322 email message.
- `4` (`EXIT_CONFIG_ERROR`): Invalid `.env` or `scoring_rules.toml` configuration.
- `5` (`EXIT_RUNTIME_ERROR`): Unexpected internal failure during analysis.

An error exit (`2..5`) writes a sanitized diagnostic message to `stderr` and **never** outputs a
`CLEAN` verdict or exposes `VT_API_KEY`.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from phishing_analyzer import __version__
from phishing_analyzer.config import (
    ConfigError,
    EnvSettings,
    load_env_settings,
    load_scoring_config,
    resolve_trusted_authserv_ids,
)
from phishing_analyzer.enrichment import VirusTotalClient, enrich_iocs
from phishing_analyzer.extractor import extract_iocs
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.report import (
    defang_free_text,
    generate_markdown_report,
    redact_sensitive_strings,
)
from phishing_analyzer.scoring import score_email

EXIT_OK = 0
EXIT_USAGE_OR_OUTPUT_EXISTS = 2
EXIT_INPUT_ERROR = 3
EXIT_CONFIG_ERROR = 4
EXIT_RUNTIME_ERROR = 5

DEFAULT_MAX_FILE_SIZE_MB = 25.0

_BINARY_MAGIC_PREFIXES = (
    b"%PDF-",
    b"PK\x03\x04",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"MZ",
    b"\x7fELF",
    b"SQLite format 3\x00",
    b"\x1f\x8b\x08",
)

_RFC5322_HEADER_LINE_RE = re.compile(rb"^[!-9;-~]{1,75}:[ \t]*.*$", re.MULTILINE)
_KNOWN_EMAIL_HEADERS = frozenset({
    b"from",
    b"to",
    b"cc",
    b"bcc",
    b"subject",
    b"date",
    b"received",
    b"return-path",
    b"reply-to",
    b"message-id",
    b"mime-version",
    b"content-type",
    b"content-transfer-encoding",
    b"authentication-results",
    b"received-spf",
    b"dkim-signature",
    b"delivered-to",
    b"sender",
})


class InputValidationError(ValueError):
    """Raised when an input path is missing, empty, oversized, or not an RFC 5322 email."""


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser with documented exit codes."""
    parser = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description=(
            "Passive SOC triage CLI that parses an .eml email, extracts and defangs IOCs, "
            "optionally enriches them via VirusTotal API v3, scores phishing risk (0-100), "
            "and outputs a Markdown triage report."
        ),
        epilog=(
            "Exit codes: 0=triage report generated, 2=CLI/overwrite error, "
            "3=invalid/missing/empty/oversized input file, 4=configuration error, "
            "5=unexpected runtime error."
        ),
    )
    parser.add_argument(
        "eml_file",
        type=Path,
        help="Path to the .eml email file to analyze.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write Markdown report to this file path (defaults to stdout). Refuses to overwrite unless --force is set.",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Allow overwriting an existing --output report file.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip all VirusTotal network lookups and run purely offline.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to custom scoring_rules.toml file.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Path to .env file (defaults to ./.env if present).",
    )
    parser.add_argument(
        "--cache-path",
        type=Path,
        default=None,
        help="Override SQLite cache file path for VirusTotal lookups.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable reading/writing the local VirusTotal SQLite cache.",
    )
    parser.add_argument(
        "--max-lookups",
        type=int,
        default=None,
        help="Maximum live VirusTotal lookups for this email (overrides config/.env).",
    )
    parser.add_argument(
        "--max-size-mb",
        type=float,
        default=DEFAULT_MAX_FILE_SIZE_MB,
        help=f"Maximum allowed .eml file size in MiB (default: {DEFAULT_MAX_FILE_SIZE_MB}).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def validate_and_read_eml(eml_path: Path, *, max_size_mb: float = DEFAULT_MAX_FILE_SIZE_MB) -> bytes:
    """Validate that `eml_path` exists, is non-empty, within size bounds, and looks like an RFC 5322 email."""
    if max_size_mb <= 0:
        raise InputValidationError("--max-size-mb must be greater than 0")

    if not eml_path.exists():
        raise InputValidationError(f"Input file not found: '{eml_path}'")
    if eml_path.is_dir():
        raise InputValidationError(f"Input path is a directory, expected an .eml file: '{eml_path}'")

    try:
        stat_info = eml_path.stat()
    except OSError as exc:
        raise InputValidationError(f"Unable to stat input file '{eml_path}': {exc}") from exc

    max_bytes = int(max_size_mb * 1024 * 1024)
    if stat_info.st_size == 0:
        raise InputValidationError(f"Input file is empty (0 bytes): '{eml_path}'")
    if stat_info.st_size > max_bytes:
        raise InputValidationError(
            f"Input file '{eml_path}' ({stat_info.st_size} bytes) exceeds maximum allowed size "
            f"({max_bytes} bytes / {max_size_mb} MiB; use --max-size-mb to adjust)"
        )

    try:
        raw_bytes = eml_path.read_bytes()
    except OSError as exc:
        raise InputValidationError(f"Unable to read input file '{eml_path}': {exc}") from exc

    if not raw_bytes.strip():
        raise InputValidationError(f"Input file contains only whitespace: '{eml_path}'")

    _verify_looks_like_email(raw_bytes, eml_path)
    return raw_bytes


def _verify_looks_like_email(raw_bytes: bytes, eml_path: Path) -> None:
    """Reject binary files (PDF, ZIP, EXE, images) and headerless plain-text/HTML/JSON files."""
    leading = raw_bytes.lstrip()
    for magic in _BINARY_MAGIC_PREFIXES:
        if leading.startswith(magic):
            raise InputValidationError(
                f"Input file '{eml_path}' appears to be a binary/non-email file, not an RFC 5322 .eml message"
            )

    # Extract header block up to the first blank line (or inspect first 16 KiB)
    header_probe = raw_bytes[:16_384]
    for sep in (b"\r\n\r\n", b"\n\n"):
        if sep in header_probe:
            header_probe = header_probe.split(sep, 1)[0]
            break

    if b"\x00" in header_probe:
        raise InputValidationError(
            f"Input file '{eml_path}' contains NUL binary bytes in header section; not a valid .eml file"
        )

    lines = header_probe.splitlines()
    if not lines:
        raise InputValidationError(f"Input file '{eml_path}' has no RFC 5322 headers")

    # Allow optional leading mbox `From ` separator line
    start_idx = 1 if lines[0].startswith(b"From ") else 0
    if start_idx >= len(lines):
        raise InputValidationError(f"Input file '{eml_path}' has no RFC 5322 headers")

    # First header line must look like `Header-Name: ...`
    first_line = lines[start_idx]
    if b":" not in first_line or first_line.startswith((b" ", b"\t", b"<", b"{", b"[")):
        raise InputValidationError(
            f"Input file '{eml_path}' does not start with RFC 5322 email headers"
        )

    matched_known_header = False
    for line in lines[start_idx:]:
        if line.startswith((b" ", b"\t")):
            continue
        if not _RFC5322_HEADER_LINE_RE.match(line):
            raise InputValidationError(
                f"Input file '{eml_path}' has invalid non-RFC 5322 line in header section"
            )
        hdr_name = line.split(b":", 1)[0].strip().lower()
        if hdr_name in _KNOWN_EMAIL_HEADERS or hdr_name.startswith(b"x-"):
            matched_known_header = True

    if not matched_known_header:
        raise InputValidationError(
            f"Input file '{eml_path}' contains no recognized RFC 5322 email headers"
        )


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    vt_client: VirusTotalClient | None = None,
) -> int:
    """CLI entry point returning documented exit codes without ever leaking secrets."""
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    parser = build_arg_parser()

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_USAGE_OR_OUTPUT_EXISTS
        return code

    if args.max_lookups is not None and args.max_lookups < 1:
        _write_error(err_stream, "--max-lookups must be >= 1", secrets=())
        return EXIT_USAGE_OR_OUTPUT_EXISTS

    # Fail fast before doing any work if --output target already exists and --force was not given
    if args.output is not None and args.output.exists() and not args.force:
        _write_error(
            err_stream,
            f"Output file '{args.output}' already exists. Pass --force to overwrite.",
            secrets=(),
        )
        return EXIT_USAGE_OR_OUTPUT_EXISTS

    secrets_to_redact: list[str] = []
    try:
        env_settings = load_env_settings(dotenv_path=args.env_file)
        if env_settings.vt_api_key:
            secrets_to_redact.append(env_settings.vt_api_key)
        if args.cache_path is not None:
            env_settings = EnvSettings(
                vt_api_key=env_settings.vt_api_key,
                vt_cache_path=args.cache_path,
                vt_cache_ttl_seconds=env_settings.vt_cache_ttl_seconds,
                vt_min_request_interval_seconds=env_settings.vt_min_request_interval_seconds,
                vt_daily_limit=env_settings.vt_daily_limit,
                vt_max_lookups_per_email=env_settings.vt_max_lookups_per_email,
                trusted_authserv_ids=env_settings.trusted_authserv_ids,
            )
        scoring_config = load_scoring_config(args.config)
    except ConfigError as exc:
        _write_error(err_stream, f"Configuration error: {exc}", secrets=secrets_to_redact)
        return EXIT_CONFIG_ERROR

    try:
        raw_bytes = validate_and_read_eml(args.eml_file, max_size_mb=args.max_size_mb)
    except InputValidationError as exc:
        _write_error(err_stream, str(exc), secrets=secrets_to_redact)
        return EXIT_INPUT_ERROR

    try:
        trusted_ids = resolve_trusted_authserv_ids(env_settings, scoring_config)
        parsed_email = parse_eml_bytes(
            raw_bytes,
            trusted_authserv_ids=trusted_ids or None,
        )
        iocs = extract_iocs(parsed_email)

        effective_max_lookups = (
            args.max_lookups
            if args.max_lookups is not None
            else scoring_config.virustotal.max_lookups_per_email
        )

        def _report_progress(msg: str) -> None:
            safe_msg = redact_sensitive_strings(defang_free_text(msg), secrets_to_redact)
            err_stream.write(f"{safe_msg}\n")
            err_stream.flush()

        enrichment = enrich_iocs(
            iocs,
            env_settings,
            offline=args.offline,
            use_cache=not args.no_cache,
            max_lookups=effective_max_lookups,
            client=vt_client,
            progress_callback=_report_progress,
        )
        score_result = score_email(parsed_email, iocs, enrichment, scoring_config)
        report_md = generate_markdown_report(
            parsed_email,
            iocs,
            enrichment,
            score_result,
            source_name=args.eml_file.name,
            redact_secrets=secrets_to_redact,
        )
    except Exception as exc:
        _write_error(
            err_stream,
            f"Unexpected runtime failure during analysis: {exc}",
            secrets=secrets_to_redact,
        )
        return EXIT_RUNTIME_ERROR

    if args.output is not None:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            mode = "w" if args.force else "x"
            with args.output.open(mode, encoding="utf-8") as handle:
                handle.write(report_md)
        except FileExistsError:
            _write_error(
                err_stream,
                f"Output file '{args.output}' already exists. Pass --force to overwrite.",
                secrets=secrets_to_redact,
            )
            return EXIT_USAGE_OR_OUTPUT_EXISTS
        except OSError as exc:
            _write_error(
                err_stream,
                f"Unable to write report to '{args.output}': {exc}",
                secrets=secrets_to_redact,
            )
            return EXIT_RUNTIME_ERROR
    else:
        out_stream.write(report_md)
        if not report_md.endswith("\n"):
            out_stream.write("\n")
        out_stream.flush()

    return EXIT_OK


def _write_error(err_stream: TextIO, message: str, *, secrets: Sequence[str]) -> None:
    sanitized = redact_sensitive_strings(defang_free_text(message), secrets)
    err_stream.write(f"Error: {sanitized}\n")
    err_stream.flush()
