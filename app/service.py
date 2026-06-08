from typing import Dict, List, Optional, Tuple

from app.detectors import detect
from app.llm_adapter import detect_with_llm, llm_available
from app.models import DetectionEngine, Finding, StrictLevel
from app.presidio_adapter import detect_with_presidio, presidio_available


HIGH_SENS = {"CN_ID", "BANK_CARD"}
MED_SENS = {"PHONE", "EMAIL", "ADDRESS_HINT", "PASSWORD_HINT"}
LOW_SENS = {"NAME_HINT"}


def _merge_findings(*groups: List[Finding]) -> List[Finding]:
    merged: Dict[Tuple[str, int, int], Finding] = {}
    for findings in groups:
        for finding in findings:
            key = (finding.entity_type, finding.start, finding.end)
            old = merged.get(key)
            if not old or finding.score > old.score:
                merged[key] = finding

    by_entity: Dict[str, List[Finding]] = {}
    for finding in merged.values():
        by_entity.setdefault(finding.entity_type, []).append(finding)

    reduced: List[Finding] = []
    for entity_findings in by_entity.values():
        kept: List[Finding] = []
        for finding in sorted(entity_findings, key=lambda x: (x.start, -(x.end - x.start), -x.score)):
            overlap = next((item for item in kept if not (finding.end <= item.start or finding.start >= item.end)), None)
            if overlap is None:
                kept.append(finding)
                continue

            current_len = finding.end - finding.start
            overlap_len = overlap.end - overlap.start
            if current_len > overlap_len or (current_len == overlap_len and finding.score > overlap.score):
                kept.remove(overlap)
                kept.append(finding)
        reduced.extend(kept)

    return sorted(reduced, key=lambda x: (x.start, -(x.end - x.start), -x.score))


def mask_text(text: str, findings: List[Finding]) -> str:
    if not findings:
        return text

    labels = {
        "CN_ID": "[身份证号]",
        "PHONE": "[手机号]",
        "BANK_CARD": "[银行卡号]",
        "EMAIL": "[邮箱]",
        "ADDRESS_HINT": "[地址]",
        "NAME_HINT": "[姓名]",
        "PASSWORD_HINT": "[密码]",
    }

    result = []
    cursor = 0
    for f in sorted(findings, key=lambda x: x.start):
        if f.start < cursor:
            continue
        result.append(text[cursor:f.start])
        result.append(labels.get(f.entity_type, "[敏感信息]"))
        cursor = f.end
    result.append(text[cursor:])
    return "".join(result)


def classify_risk(findings: List[Finding], strict_level: StrictLevel) -> str:
    if not findings:
        return "low"

    high_count = sum(1 for f in findings if f.entity_type in HIGH_SENS)
    med_count = sum(1 for f in findings if f.entity_type in MED_SENS)

    if strict_level == StrictLevel.high:
        if high_count >= 1 or med_count >= 2:
            return "high"
        return "medium"

    if strict_level == StrictLevel.medium:
        if high_count >= 1 or med_count >= 3:
            return "high"
        if med_count >= 1:
            return "medium"
        return "low"

    if high_count >= 1:
        return "high"
    if med_count >= 2:
        return "medium"
    return "low"


def make_decision(risk_level: str) -> str:
    if risk_level == "high":
        return "review"
    if risk_level == "medium":
        return "review"
    return "pass"


def resolve_engine(requested: DetectionEngine) -> str:
    if requested == DetectionEngine.rule:
        return "rule"
    if requested == DetectionEngine.presidio:
        return "presidio" if presidio_available() else "rule"
    if requested == DetectionEngine.llm:
        if not llm_available():
            raise RuntimeError("LLM engine requires CUDA GPU and local model path.")
        return "llm"

    if presidio_available():
        return "hybrid"
    return "rule"


def review_text(
    text: str,
    strict_level: StrictLevel,
    entity_types: Optional[List[str]] = None,
    detection_engine: DetectionEngine = DetectionEngine.auto,
):
    engine_used = resolve_engine(detection_engine)
    if engine_used == "presidio":
        findings = detect_with_presidio(text, entity_types=entity_types)
    elif engine_used == "hybrid":
        findings = _merge_findings(
            detect(text, entity_types=entity_types),
            detect_with_presidio(text, entity_types=entity_types),
        )
    elif engine_used == "llm":
        findings = detect_with_llm(text, entity_types=entity_types)
    else:
        findings = detect(text, entity_types=entity_types)

    risk_level = classify_risk(findings, strict_level)
    decision = make_decision(risk_level)
    return findings, risk_level, decision, engine_used
