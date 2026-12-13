import re
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class _DlpRule:
    entity_type: str
    category: str  # "SECRET" | "PII"
    tag: str
    weight: float
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


def _luhn_check(candidate: str) -> bool:
    """Validate credit card digit string with the Luhn checksum algorithm."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


_DLP_RULES: tuple[_DlpRule, ...] = (
    # Secret Detectors (evaluated before PII so tokens don't collide with generic patterns)
    _DlpRule(
        entity_type="pem_private_key",
        category="SECRET",
        tag="[REDACTED_PRIVATE_KEY]",
        weight=0.98,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
            r"(?:[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)?",
        ),
    ),
    _DlpRule(
        entity_type="bearer_jwt",
        category="SECRET",
        tag="[REDACTED_JWT]",
        weight=0.92,
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"
        ),
    ),
    _DlpRule(
        entity_type="aws_access_key",
        category="SECRET",
        tag="[REDACTED_AWS_KEY]",
        weight=0.96,
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    _DlpRule(
        entity_type="api_key",
        category="SECRET",
        tag="[REDACTED_API_KEY]",
        weight=0.95,
        pattern=re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    ),
    _DlpRule(
        entity_type="github_pat",
        category="SECRET",
        tag="[REDACTED_API_KEY]",
        weight=0.95,
        pattern=re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    ),
    # PII Detectors
    _DlpRule(
        entity_type="email_address",
        category="PII",
        tag="[REDACTED_EMAIL]",
        weight=0.65,
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    _DlpRule(
        entity_type="us_ssn",
        category="PII",
        tag="[REDACTED_SSN]",
        weight=0.88,
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    _DlpRule(
        entity_type="credit_card",
        category="PII",
        tag="[REDACTED_CC]",
        weight=0.90,
        pattern=re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        validator=_luhn_check,
    ),
    _DlpRule(
        entity_type="phone_number",
        category="PII",
        tag="[REDACTED_PHONE]",
        weight=0.55,
        pattern=re.compile(
            r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
        ),
    ),
)


@dataclass
class OutputScanResult:
    """Structured result returned by the outbound DLP and secret redaction scanner."""

    has_sensitive_data: bool
    has_secrets: bool
    has_pii: bool
    risk_score: float
    owasp_category: str
    scanner_triggered: str
    sanitized_text: str
    detections: list[dict[str, Any]] = field(default_factory=list)


def scan_output(text: str, redact_pii: bool = True) -> OutputScanResult:
    """
    Scan LLM output text for secrets and PII (OWASP LLM02_SENSITIVE_INFO_DISCLOSURE).

    Matches are collected in priority order without span overlaps; when redact_pii is True,
    all matched secrets and PII entities are replaced inline with deterministic tags.
    """
    if not text:
        return OutputScanResult(
            has_sensitive_data=False,
            has_secrets=False,
            has_pii=False,
            risk_score=0.0,
            owasp_category="CLEAN",
            scanner_triggered="NONE",
            sanitized_text=text,
            detections=[],
        )

    matched_spans: list[tuple[int, int, _DlpRule]] = []

    def _overlaps(start: int, end: int) -> bool:
        for existing_start, existing_end, _ in matched_spans:
            if start < existing_end and end > existing_start:
                return True
        return False

    for rule in _DLP_RULES:
        for match in rule.pattern.finditer(text):
            start, end = match.span()
            if _overlaps(start, end):
                continue
            if rule.validator is not None and not rule.validator(match.group(0)):
                continue
            matched_spans.append((start, end, rule))

    if not matched_spans:
        return OutputScanResult(
            has_sensitive_data=False,
            has_secrets=False,
            has_pii=False,
            risk_score=0.0,
            owasp_category="CLEAN",
            scanner_triggered="NONE",
            sanitized_text=text,
            detections=[],
        )

    matched_spans.sort(key=lambda item: item[0])

    # Build sanitized text in a single pass when redaction is enabled
    if redact_pii:
        pieces: list[str] = []
        cursor = 0
        for start, end, rule in matched_spans:
            pieces.append(text[cursor:start])
            pieces.append(rule.tag)
            cursor = end
        pieces.append(text[cursor:])
        sanitized_text = "".join(pieces)
    else:
        sanitized_text = text

    summary_map: dict[str, dict[str, Any]] = {}
    has_secrets = False
    has_pii = False
    complement = 1.0

    for _, _, rule in matched_spans:
        if rule.category == "SECRET":
            has_secrets = True
        else:
            has_pii = True
        complement *= max(0.0, 1.0 - rule.weight)
        entry = summary_map.get(rule.entity_type)
        if entry is None:
            summary_map[rule.entity_type] = {
                "type": rule.entity_type,
                "category": rule.category,
                "tag": rule.tag,
                "count": 1,
            }
        else:
            entry["count"] += 1

    risk_score = round(min(1.0, 1.0 - complement), 4)

    return OutputScanResult(
        has_sensitive_data=True,
        has_secrets=has_secrets,
        has_pii=has_pii,
        risk_score=risk_score,
        owasp_category="LLM02_SENSITIVE_INFO_DISCLOSURE",
        scanner_triggered="OutputDLPScanner",
        sanitized_text=sanitized_text,
        detections=list(summary_map.values()),
    )
