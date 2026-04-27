import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional

from app.models import Finding


@dataclass
class RuleSpec:
    entity_type: str
    pattern: re.Pattern
    score: float
    reason: str
    validator: Optional[Callable[[str], bool]] = None


ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
ID_CHECKSUM = ["1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2"]


ADDRESS_CORE_RE = re.compile(r"(?:[一-龥]{2,12}(?:省|自治区|特别行政区)|[一-龥]{2,12}市|[一-龥]{2,12}(?:区|县|旗))")
ADDRESS_CUE_RE = re.compile(r"(?:来到了|来到|到了|寄到|送到|位于|住在|家住|地址(?:是|为)?|住址(?:是|为)?)")
PASSWORD_CORE_RE = re.compile(r"[A-Za-z0-9@#._-]{4,16}")


def _normalize_match(entity_type: str, text: str, start: int, end: int) -> tuple[int, int]:
    value = text[start:end]
    if entity_type == "ADDRESS_HINT":
        cue = ADDRESS_CUE_RE.search(value)
        offset = cue.end() if cue else 0
        match = ADDRESS_CORE_RE.search(value[offset:])
        if match:
            start = start + offset + match.start()
    elif entity_type == "PASSWORD_HINT":
        match = PASSWORD_CORE_RE.search(value)
        if match:
            start = start + match.start()
            end = start + len(match.group(0))
    return start, end


def is_valid_cn_id(value: str) -> bool:
    v = value.upper()
    if not re.fullmatch(r"\d{17}[\dX]", v):
        return False
    total = sum(int(v[i]) * ID_WEIGHTS[i] for i in range(17))
    return ID_CHECKSUM[total % 11] == v[-1]


def is_valid_bank_card(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if len(digits) < 12 or len(digits) > 19:
        return False
    checksum = 0
    reverse = digits[::-1]
    for idx, d in enumerate(reverse):
        if idx % 2 == 1:
            d = d * 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


RULES: List[RuleSpec] = [
    RuleSpec(
        entity_type="CN_ID",
        pattern=re.compile(r"(?<!\d)(\d{17}[\dXx])(?!\d)"),
        score=0.99,
        reason="中国居民身份证号码命中，包含校验位",
        validator=is_valid_cn_id,
    ),
    RuleSpec(
        entity_type="CN_ID",
        pattern=re.compile(r"(?:身份证号|身份证)[^\dA-Za-z]{0,48}(\d{17}[\dXx])"),
        score=0.88,
        reason="身份证字段上下文命中",
    ),
    RuleSpec(
        entity_type="CN_ID",
        pattern=re.compile(r"(?:身份证号|身份证)[^\dA-Za-z]{0,48}(\d{15,18}[\dXx]?)"),
        score=0.74,
        reason="身份证字段弱上下文命中（OCR容错）",
    ),
    RuleSpec(
        entity_type="PHONE",
        pattern=re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)"),
        score=0.97,
        reason="中国大陆手机号命中",
    ),
    RuleSpec(
        entity_type="BANK_CARD",
        pattern=re.compile(r"(?<!\d)(\d{12,19})(?!\d)"),
        score=0.98,
        reason="银行卡号格式命中并通过 Luhn 校验",
        validator=is_valid_bank_card,
    ),
    RuleSpec(
        entity_type="BANK_CARD",
        pattern=re.compile(r"(?:银行卡号|银行卡|信用卡号|信用卡|卡号)[^\d]{0,16}(\d{12,19})"),
        score=0.86,
        reason="银行卡字段上下文命中",
    ),
    RuleSpec(
        entity_type="EMAIL",
        pattern=re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])"),
        score=0.95,
        reason="邮箱地址命中",
    ),
    RuleSpec(
        entity_type="PASSWORD_HINT",
        pattern=re.compile(r"(?:密\s*码|口\s*令|验\s*证\s*码)[^A-Za-z0-9]{0,8}([A-Za-z0-9@#._-]{4,16})"),
        score=0.84,
        reason="密码字段上下文命中",
    ),
    RuleSpec(
        entity_type="ADDRESS_HINT",
        pattern=re.compile(r"(((?:(?:[一-龥]{2,12}(?:省|自治区|特别行政区))(?:[一-龥]{2,12}市)?(?:[一-龥]{2,12}(?:区|县|旗))?)|(?:(?:[一-龥]{2,12}市)(?:[一-龥]{2,12}(?:区|县|旗))?)|(?:[一-龥]{2,12}(?:区|县|旗)))[一-龥\d\s]{0,30}(?:街道|镇|乡|路|大道|巷|村|小区|花园|家园|公寓|大厦|广场|城|苑)[一-龥\d\s]{0,40}(?:号|栋|幢|单元|室|座))"),
        score=0.78,
        reason="地址启发式命中",
    ),
    RuleSpec(
        entity_type="NAME_HINT",
        pattern=re.compile(r"(?:(?:姓名|联系人|用户)[:：\s]*)([一-龥]{2,4})"),
        score=0.82,
        reason="姓名字段启发式命中",
    ),
]


def detect(text: str, entity_types: Optional[Iterable[str]] = None) -> List[Finding]:
    allowed = set(entity_types) if entity_types else None
    findings: List[Finding] = []

    for rule in RULES:
        if allowed and rule.entity_type not in allowed:
            continue

        for m in rule.pattern.finditer(text):
            value = m.group(1) if m.lastindex else m.group(0)
            if rule.validator and not rule.validator(value):
                continue
            start = m.start(1) if m.lastindex else m.start(0)
            end = m.end(1) if m.lastindex else m.end(0)
            start, end = _normalize_match(rule.entity_type, text, start, end)
            findings.append(
                Finding(
                    entity_type=rule.entity_type,
                    start=start,
                    end=end,
                    score=rule.score,
                    text_fragment=text[start:end],
                    reason=rule.reason,
                )
            )

    uniq: Dict[str, Finding] = {}
    for f in findings:
        key = f"{f.entity_type}:{f.start}:{f.end}"
        old = uniq.get(key)
        if not old or f.score > old.score:
            uniq[key] = f

    return sorted(uniq.values(), key=lambda x: (x.start, -(x.end - x.start)))
