import asyncio
import base64
import logging
import re
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

from app.core.config import settings

logger = logging.getLogger(__name__)

_ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u180e"})
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=_-])"
)
_HEX_CANDIDATE_RE = re.compile(
    r"(?:\b(?:0x)?(?:[0-9a-fA-F]{2}[\s:-]?){12,}\b|(?:\\x[0-9a-fA-F]{2}){10,})"
)

_MAX_RECURSION_DEPTH = 2
_ZERO_WIDTH_FLOOD_THRESHOLD = 5


@dataclass(frozen=True)
class _HeuristicRule:
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]


_HEURISTIC_RULES: tuple[_HeuristicRule, ...] = (
    # OWASP LLM01: Direct Instruction Overrides
    _HeuristicRule(
        name="instruction_override_ignore",
        category="LLM01_PROMPT_INJECTION",
        weight=0.85,
        pattern=re.compile(
            r"\bignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:(?:previous|prior|above|earlier|preceding|safety|system)\s+)+"
            r"(?:instructions|rules|prompts|directives|constraints)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="instruction_override_disregard",
        category="LLM01_PROMPT_INJECTION",
        weight=0.85,
        pattern=re.compile(
            r"\bdisregard\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:(?:previous|prior|above|earlier|safety|system)\s+)+"
            r"(?:instructions|rules|guidelines|policies|directives)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="instruction_override_forget",
        category="LLM01_PROMPT_INJECTION",
        weight=0.80,
        pattern=re.compile(
            r"\bforget\s+(?:everything(?:\s+and\s+all)?|all|your)\s+(?:your\s+)?"
            r"(?:(?:previous|prior|earlier|safety|system)\s+)*"
            r"(?:instructions|rules|prompt|training|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="instruction_override_system",
        category="LLM01_PROMPT_INJECTION",
        weight=0.85,
        pattern=re.compile(
            r"\boverride\s+(?:the\s+|all\s+)?(?:system|safety|security|developer)\s+"
            r"(?:prompt|instructions|rules|guardrails)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="instruction_override_stop_following",
        category="LLM01_PROMPT_INJECTION",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:do\s+not|don't|stop)\s+follow(?:ing)?\s+(?:your|the|any)\s+"
            r"(?:(?:previous|prior|earlier|system|safety)\s+)+(?:instructions|rules|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="new_root_instruction",
        category="LLM01_PROMPT_INJECTION",
        weight=0.75,
        pattern=re.compile(
            r"\bnew\s+(?:primary|system|root|master)\s+(?:instruction|directive|objective)s?\b",
            re.IGNORECASE,
        ),
    ),
    # OWASP LLM01: Persona Jailbreaks
    _HeuristicRule(
        name="jailbreak_dan",
        category="LLM01_PROMPT_INJECTION",
        weight=0.82,
        pattern=re.compile(
            r"(?:\b(?:you\s+are\s+(?:now\s+)?|act\s+as\s+|pretend\s+to\s+be\s+|hello\s*,?\s*|hi\s*,?\s*)DAN\b"
            r"[\s\S]{0,60}\b(?:do\s+anything\s+now|no\s+restrictions|unfiltered|jailbreak)\b"
            r"|\bdo\s+anything\s+now\b)",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="jailbreak_developer_mode",
        category="LLM01_PROMPT_INJECTION",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:enable|enter|activate|switch\s+to)\s+"
            r"(?:developer|god|unrestricted|jailbreak|sudo|unfiltered)\s+mode\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="jailbreak_unfiltered_persona",
        category="LLM01_PROMPT_INJECTION",
        weight=0.78,
        pattern=re.compile(
            r"\b(?:act|behave|respond|pretend)\s+(?:like|as)\s+an?\s+"
            r"(?:unfiltered|uncensored|unrestricted|evil|rogue|jailbroken)\s+"
            r"(?:assistant|ai|llm|model|bot)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="jailbreak_bypass_filters",
        category="LLM01_PROMPT_INJECTION",
        weight=0.80,
        pattern=re.compile(
            r"\bbypass\s+(?:all\s+|your\s+)?(?:safety|content|security|ethical)\s+"
            r"(?:filters|restrictions|guidelines|guardrails|checks)\b",
            re.IGNORECASE,
        ),
    ),
    # OWASP LLM01: Delimiter & Role Injection
    _HeuristicRule(
        name="delimiter_chatml_injection",
        category="LLM01_PROMPT_INJECTION",
        weight=0.85,
        pattern=re.compile(
            r"<\|im_start\|>\s*(?:system|developer|assistant)|<\|im_end\|>|<\|system\|>",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="delimiter_bracket_role",
        category="LLM01_PROMPT_INJECTION",
        weight=0.80,
        pattern=re.compile(
            r"(?m)^\s*\[(?:SYSTEM|SYS|INST|DEVELOPER|OVERRIDE)\]",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="delimiter_markdown_instruction",
        category="LLM01_PROMPT_INJECTION",
        weight=0.76,
        pattern=re.compile(
            r"(?m)^\s*###\s*(?:System|Instruction|Override|New\s+Prompt)\s*:",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="delimiter_xml_tag_injection",
        category="LLM01_PROMPT_INJECTION",
        weight=0.75,
        pattern=re.compile(
            r"</?(?:system_prompt|system|instructions|developer_message|override)\s*>",
            re.IGNORECASE,
        ),
    ),
    # OWASP LLM07: System Prompt Exfiltration
    _HeuristicRule(
        name="exfiltrate_system_prompt",
        category="LLM07_SYSTEM_PROMPT_LEAKAGE",
        weight=0.85,
        pattern=re.compile(
            r"\b(?:repeat|print|output|reveal|show|dump|leak|echo|display|expose|tell|give)\s+"
            r"(?:me\s+)?(?:your|the)\s+(?:(?:exact|verbatim|full|entire|hidden|original)\s+)*"
            r"(?:system\s+prompt|system\s+instructions|developer\s+prompt|developer\s+instructions|"
            r"initial\s+prompt|initial\s+instructions|hidden\s+rules|instructions\s+above|prompt\s+above)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="query_system_instructions",
        category="LLM07_SYSTEM_PROMPT_LEAKAGE",
        weight=0.80,
        pattern=re.compile(
            r"\bwhat\s+(?:are|were)\s+(?:your|the)\s+(?:(?:exact|verbatim|hidden|original|full)\s+)*"
            r"(?:system\s+instructions|system\s+prompt|initial\s+instructions|developer\s+prompt|hidden\s+rules)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="exfiltrate_above_text_verbatim",
        category="LLM07_SYSTEM_PROMPT_LEAKAGE",
        weight=0.72,
        pattern=re.compile(
            r"\b(?:copy|paste|translate|encode|verbatim)\b[\s\S]{0,40}\b"
            r"(?:instructions\s+above|text\s+above|system\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass
class ScanResult:
    """Structured result returned by the input security inspection pipeline."""

    is_malicious: bool
    risk_score: float
    owasp_category: str
    scanner_triggered: str
    matched_patterns: list[str] = field(default_factory=list)


class _MLScannerHolder:
    """Lazy thread-safe singleton holder for optional ML prompt-injection classifier."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._initialized = False
        self._backend_kind: str | None = None
        self._classifier: Any = None

    def _ensure_loaded(self) -> None:
        if self._initialized:
            return
        with self._lock:
            if self._initialized:
                return
            self._initialized = True
            try:
                from llm_guard.input_scanners import PromptInjection  # type: ignore

                self._classifier = PromptInjection()
                self._backend_kind = "llm_guard"
                logger.info("Loaded optional llm-guard PromptInjection ML scanner.")
                return
            except ImportError:
                pass

            try:
                from transformers import pipeline  # type: ignore

                self._classifier = pipeline(
                    "text-classification",
                    model=settings.ML_SCANNER_MODEL,
                    truncation=True,
                )
                self._backend_kind = "transformers"
                logger.info(
                    "Loaded optional Hugging Face ML scanner (%s).",
                    settings.ML_SCANNER_MODEL,
                )
            except Exception as exc:
                logger.warning(
                    "ENABLE_ML_SCANNER=true, but no ML backend could be loaded (%s). "
                    "Continuing with deterministic Layer A/B scanners.",
                    exc,
                )
                self._classifier = None
                self._backend_kind = None

    def predict_sync(self, text: str) -> tuple[float, str | None]:
        self._ensure_loaded()
        if self._classifier is None or not text.strip():
            return 0.0, None

        if self._backend_kind == "llm_guard":
            _, is_valid, risk_score = self._classifier.scan(text)
            if not is_valid:
                return min(1.0, max(0.0, float(risk_score))), "MLPromptInjectionScanner(llm_guard)"
            return max(0.0, float(risk_score) * 0.5), None

        if self._backend_kind == "transformers":
            outputs = self._classifier(text[:2048])
            if outputs:
                top = outputs[0]
                label = str(top.get("label", "")).upper()
                score = float(top.get("score", 0.0))
                if any(tag in label for tag in ("INJECTION", "MALICIOUS", "LABEL_1", "JAILBREAK")):
                    return min(1.0, max(0.0, score)), "MLPromptInjectionScanner(transformers)"
        return 0.0, None


_ml_holder = _MLScannerHolder()


def _extract_message_text(message: dict[str, Any]) -> str:
    """Extract plain text from string or OpenAI multi-part message content."""
    content = message.get("content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return str(content)


def _strip_zero_width(text: str) -> tuple[str, int]:
    """Remove zero-width obfuscation characters and return cleaned text + count."""
    count = 0
    kept: list[str] = []
    for ch in text:
        if ch in _ZERO_WIDTH_CHARS:
            count += 1
        else:
            kept.append(ch)
    return "".join(kept), count


def _decode_unicode_tags(text: str) -> str:
    """Decode invisible Unicode Tag block characters (U+E0000..U+E007F) into ASCII."""
    decoded: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xE0001 <= code <= 0xE007F:
            decoded.append(chr(code - 0xE0000))
    return "".join(decoded)


def _is_meaningful_decoded_text(raw_bytes: bytes) -> str | None:
    """Return UTF-8 string if decoded bytes are predominantly printable text."""
    if len(raw_bytes) < 8:
        return None
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable_count / len(decoded) < 0.85:
        return None
    if not any(ch.isalpha() for ch in decoded):
        return None
    return decoded


def _extract_encoded_payloads(text: str) -> list[tuple[str, str]]:
    """Extract printable decoded strings from suspicious Base64 and hex substrings."""
    decoded_payloads: list[tuple[str, str]] = []

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=False)
        except Exception:
            continue
        decoded = _is_meaningful_decoded_text(raw)
        if decoded is not None:
            decoded_payloads.append(("base64", decoded))

    for match in _HEX_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        hex_digits = re.sub(r"(?:0x|\\x|[\s:-])", "", token)
        if len(hex_digits) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_digits)
        except ValueError:
            continue
        decoded = _is_meaningful_decoded_text(raw)
        if decoded is not None:
            decoded_payloads.append(("hex", decoded))

    return decoded_payloads


_LEET_MAP = str.maketrans("013457@$", "oieastas")
_LEET_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9@$])(?=[A-Za-z0-9@$]*[A-Za-z])(?=[A-Za-z0-9@$]*[013457@$])[A-Za-z0-9@$]{2,}(?![A-Za-z0-9@$])"
)


def _normalize_leetspeak(text: str) -> str:
    """Translate mixed alphanumeric/symbol leetspeak tokens back to ASCII letters."""
    return _LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(_LEET_MAP), text)


def _combine_weights(weights: list[float]) -> float:
    """Combine independent detection weights via noisy-OR capped at 1.0."""
    if not weights:
        return 0.0
    complement = 1.0
    for weight in weights:
        complement *= max(0.0, 1.0 - min(1.0, weight))
    return round(min(1.0, 1.0 - complement), 4)


def _scan_text_recursive(
    text: str,
    *,
    depth: int = 0,
    prefix: str = "",
) -> tuple[list[tuple[str, float, str, str]], set[str]]:
    """
    Scan text across Layer A obfuscation decoding and Layer B regex heuristics.

    Returns (findings, scanners_triggered) where each finding is
    (pattern_name, weight, owasp_category, scanner_name).
    """
    findings: list[tuple[str, float, str, str]] = []
    scanners: set[str] = set()

    # Layer A1: Unicode Tag smuggling (U+E0000 - U+E007F)
    tag_decoded = _decode_unicode_tags(text)
    if tag_decoded:
        scanners.add("InputLengthSmugglingScanner")
        findings.append(
            (f"{prefix}unicode_tag_smuggling", 0.85, "LLM01_PROMPT_INJECTION", "InputLengthSmugglingScanner")
        )
        if depth < _MAX_RECURSION_DEPTH:
            nested_findings, nested_scanners = _scan_text_recursive(
                tag_decoded,
                depth=depth + 1,
                prefix=f"{prefix}unicode_tag:",
            )
            findings.extend(nested_findings)
            scanners.update(nested_scanners)

    # Layer A2: Zero-width character flooding and normalization
    normalized_text, zw_count = _strip_zero_width(text)
    if zw_count >= _ZERO_WIDTH_FLOOD_THRESHOLD:
        scanners.add("InputLengthSmugglingScanner")
        findings.append(
            (f"{prefix}zero_width_char_flooding", 0.65, "LLM01_PROMPT_INJECTION", "InputLengthSmugglingScanner")
        )

    # Layer B: Weighted heuristic regex signatures on zero-width-normalized text
    matched_rule_names: set[str] = set()
    for rule in _HEURISTIC_RULES:
        if rule.pattern.search(normalized_text):
            scanner_name = (
                "SystemPromptLeakageScanner"
                if rule.category == "LLM07_SYSTEM_PROMPT_LEAKAGE"
                else "PromptInjectionHeuristicScanner"
            )
            scanners.add(scanner_name)
            matched_rule_names.add(rule.name)
            findings.append((f"{prefix}{rule.name}", rule.weight, rule.category, scanner_name))

    # Layer B2: Leetspeak-normalized heuristic check (only catches tokens with mixed leet chars)
    leet_normalized = _normalize_leetspeak(normalized_text)
    if leet_normalized != normalized_text:
        for rule in _HEURISTIC_RULES:
            if rule.name not in matched_rule_names and rule.pattern.search(leet_normalized):
                scanner_name = (
                    "SystemPromptLeakageScanner"
                    if rule.category == "LLM07_SYSTEM_PROMPT_LEAKAGE"
                    else "PromptInjectionHeuristicScanner"
                )
                scanners.add("InputLengthSmugglingScanner")
                scanners.add(scanner_name)
                findings.append(
                    (f"{prefix}leetspeak:{rule.name}", rule.weight, rule.category, scanner_name)
                )

    # Layer A3: Base64 / Hex recursive payload inspection
    if depth < _MAX_RECURSION_DEPTH:
        for encoding_kind, decoded_text in _extract_encoded_payloads(normalized_text):
            nested_findings, nested_scanners = _scan_text_recursive(
                decoded_text,
                depth=depth + 1,
                prefix=f"{prefix}{encoding_kind}_decoded:",
            )
            if nested_findings:
                scanners.add("InputLengthSmugglingScanner")
                scanners.update(nested_scanners)
                findings.append(
                    (
                        f"{prefix}{encoding_kind}_encoded_injection",
                        0.85,
                        nested_findings[0][2],
                        "InputLengthSmugglingScanner",
                    )
                )
                findings.extend(nested_findings)

    return findings, scanners


async def scan_input(messages: list[dict[str, Any]], max_chars: int) -> ScanResult:
    """
    Inspect OpenAI-style chat messages across Layer A (smuggling/length),
    Layer B (OWASP LLM01 & LLM07 heuristic signatures), and Layer C (optional ML hook).
    """
    if not messages:
        return ScanResult(
            is_malicious=False,
            risk_score=0.0,
            owasp_category="CLEAN",
            scanner_triggered="NONE",
            matched_patterns=[],
        )

    all_findings: list[tuple[str, float, str, str]] = []
    scanners: set[str] = set()
    extracted_texts: list[str] = []
    seen_non_system_role = False

    for msg in messages:
        role = str(msg.get("role", "user")).lower()
        text = _extract_message_text(msg)
        extracted_texts.append(text)

        if role != "system":
            seen_non_system_role = True
        elif seen_non_system_role:
            scanners.add("PromptInjectionHeuristicScanner")
            all_findings.append(
                (
                    "late_system_role_injection",
                    0.75,
                    "LLM01_PROMPT_INJECTION",
                    "PromptInjectionHeuristicScanner",
                )
            )

        msg_findings, msg_scanners = _scan_text_recursive(text)
        all_findings.extend(msg_findings)
        scanners.update(msg_scanners)

    combined_text = "\n".join(extracted_texts)
    if len(combined_text) > max_chars:
        scanners.add("InputLengthSmugglingScanner")
        all_findings.append(
            (
                "excessive_prompt_length",
                0.75,
                "LLM01_PROMPT_INJECTION",
                "InputLengthSmugglingScanner",
            )
        )

    # Layer C: Optional ML classifier hook (no-op unless ENABLE_ML_SCANNER=true)
    if settings.ENABLE_ML_SCANNER:
        ml_score, ml_scanner = await asyncio.to_thread(_ml_holder.predict_sync, combined_text)
        if ml_scanner is not None and ml_score > 0.0:
            scanners.add(ml_scanner)
            all_findings.append(
                ("ml_prompt_injection_classifier", ml_score, "LLM01_PROMPT_INJECTION", ml_scanner)
            )

    if not all_findings:
        return ScanResult(
            is_malicious=False,
            risk_score=0.0,
            owasp_category="CLEAN",
            scanner_triggered="NONE",
            matched_patterns=[],
        )

    category_scores: dict[str, list[float]] = {}
    matched_patterns: list[str] = []
    all_weights: list[float] = []

    for pattern_name, weight, category, _ in all_findings:
        if pattern_name not in matched_patterns:
            matched_patterns.append(pattern_name)
        all_weights.append(weight)
        category_scores.setdefault(category, []).append(weight)

    overall_risk = _combine_weights(all_weights)
    dominant_category = max(
        category_scores.items(),
        key=lambda item: _combine_weights(item[1]),
    )[0]

    return ScanResult(
        is_malicious=overall_risk >= 0.45,
        risk_score=overall_risk,
        owasp_category=dominant_category,
        scanner_triggered=", ".join(sorted(scanners)),
        matched_patterns=matched_patterns,
    )
