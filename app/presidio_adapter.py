from functools import lru_cache
from typing import Dict, Iterable, List, Optional

from app.detectors import is_valid_bank_card, is_valid_cn_id
from app.models import Finding

ADDRESS_CORE_RE = __import__('re').compile(r"(?:[\u4e00-\u9fa5]{2,12}(?:省|自治区|特别行政区)|[\u4e00-\u9fa5]{2,12}市|[\u4e00-\u9fa5]{2,12}(?:区|县|旗))")
ADDRESS_CUE_RE = __import__('re').compile(r"(?:来到了|来到|到了|寄到|送到|位于|住在|家住|地址(?:是|为)?|住址(?:是|为)?)")
PASSWORD_CORE_RE = __import__('re').compile(r"[A-Za-z0-9@#._-]{4,16}")


def presidio_available() -> bool:
    try:
        import presidio_analyzer  # noqa: F401

        return True
    except Exception:
        return False


@lru_cache(maxsize=1)
def _get_recognizers():
    from presidio_analyzer import Pattern, PatternRecognizer

    return [
        PatternRecognizer(
            supported_entity="CN_ID",
            patterns=[
                Pattern(name="cn_id", regex=r"(?<!\d)\d{17}[\dXx](?!\d)", score=0.6),
                Pattern(name="cn_id_context", regex=r"(?:身份证号|身份证)[^\dA-Za-z]{0,48}\d{17}[\dXx]", score=0.72),
            ],
            supported_language="zh",
        ),
        PatternRecognizer(
            supported_entity="PHONE",
            patterns=[Pattern(name="phone", regex=r"(?<!\d)1[3-9]\d{9}(?!\d)", score=0.7)],
            supported_language="zh",
        ),
        PatternRecognizer(
            supported_entity="BANK_CARD",
            patterns=[
                Pattern(name="bank_card", regex=r"(?<!\d)\d{12,19}(?!\d)", score=0.55),
                Pattern(name="bank_card_context", regex=r"(?:银行卡号|银行卡|信用卡号|信用卡|卡号)[^\d]{0,16}\d{12,19}", score=0.68),
            ],
            supported_language="zh",
        ),
        PatternRecognizer(
            supported_entity="EMAIL",
            patterns=[
                Pattern(
                    name="email",
                    regex=r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])",
                    score=0.75,
                )
            ],
            supported_language="zh",
        ),
        PatternRecognizer(
            supported_entity="PASSWORD_HINT",
            patterns=[
                Pattern(
                    name="password_hint",
                    regex=r"(?:密\s*码|口\s*令|验\s*证\s*码)[^A-Za-z0-9]{0,8}[A-Za-z0-9@#._-]{4,16}",
                    score=0.65,
                )
            ],
            supported_language="zh",
        ),
        PatternRecognizer(
            supported_entity="ADDRESS_HINT",
            patterns=[
                Pattern(
                    name="address",
                    regex=r"(?:(?:(?:[\u4e00-\u9fa5]{2,12}(?:省|自治区|特别行政区))(?:[\u4e00-\u9fa5]{2,12}市)?(?:[\u4e00-\u9fa5]{2,12}(?:区|县|旗))?)|(?:(?:[\u4e00-\u9fa5]{2,12}市)(?:[\u4e00-\u9fa5]{2,12}(?:区|县|旗))?)|(?:[\u4e00-\u9fa5]{2,12}(?:区|县|旗)))[\u4e00-\u9fa5\d\s]{0,30}(?:街道|镇|乡|路|大道|巷|村|小区|花园|家园|公寓|大厦|广场|城|苑)[\u4e00-\u9fa5\d\s]{0,40}(?:号|栋|幢|单元|室|座)",
                    score=0.6,
                )
            ],
            supported_language="zh",
        ),
        PatternRecognizer(
            supported_entity="NAME_HINT",
            patterns=[Pattern(name="name_hint", regex=r"(?:(?:姓名|联系人|用户)[:：\s]*)[\u4e00-\u9fa5]{2,4}", score=0.5)],
            supported_language="zh",
        ),
    ]


def _valid(entity_type: str, value: str) -> bool:
    if entity_type == "CN_ID":
        digits = __import__('re').search(r"\d{15,18}[\dXx]?", value)
        if not digits:
            return False
        token = digits.group(0)
        if len(token) == 18:
            return is_valid_cn_id(token)
        return len(token) >= 15
    if entity_type == "BANK_CARD":
        digits = "".join(ch for ch in value if ch.isdigit())
        return is_valid_bank_card(digits) if 12 <= len(digits) <= 19 else False
    return True


def _normalize_span(entity_type: str, text: str, start: int, end: int) -> tuple[int, int, str]:
    value = text[start:end]
    if entity_type == "CN_ID":
        match = __import__('re').search(r"\d{17}[\dXx]", value)
        if match:
            return start + match.start(), start + match.end(), value[match.start():match.end()]
    if entity_type == "BANK_CARD":
        match = __import__('re').search(r"\d{12,19}", value)
        if match:
            return start + match.start(), start + match.end(), value[match.start():match.end()]
    if entity_type == "PASSWORD_HINT":
        match = PASSWORD_CORE_RE.search(value)
        if match:
            return start + match.start(), start + match.end(), value[match.start():match.end()]
    if entity_type == "ADDRESS_HINT":
        cue = ADDRESS_CUE_RE.search(value)
        offset = cue.end() if cue else 0
        match = ADDRESS_CORE_RE.search(value[offset:])
        if match:
            return start + offset + match.start(), end, value[offset + match.start():]
    return start, end, value


def detect_with_presidio(text: str, entity_types: Optional[Iterable[str]] = None) -> List[Finding]:
    allowed = set(entity_types) if entity_types else None
    findings: List[Finding] = []

    for rec in _get_recognizers():
        entity = rec.supported_entities[0]
        if allowed and entity not in allowed:
            continue
        results = rec.analyze(text=text, entities=[entity], nlp_artifacts=None)
        for r in results:
            start, end, value = _normalize_span(r.entity_type, text, r.start, r.end)
            if not _valid(r.entity_type, value):
                continue
            findings.append(
                Finding(
                    entity_type=r.entity_type,
                    start=start,
                    end=end,
                    score=round(float(r.score), 4),
                    text_fragment=value,
                    reason="Presidio PatternRecognizer命中",
                )
            )

    uniq: Dict[str, Finding] = {}
    for f in findings:
        key = f"{f.entity_type}:{f.start}:{f.end}"
        old = uniq.get(key)
        if not old or f.score > old.score:
            uniq[key] = f

    return sorted(uniq.values(), key=lambda x: (x.start, -(x.end - x.start)))
