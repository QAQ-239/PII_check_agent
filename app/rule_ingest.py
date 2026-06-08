import json
import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, List, Optional
from uuid import uuid4

from app.llm_adapter import _extract_json_array, _generate, llm_available
from app.models import (
    RuleDraft,
    RuleIngestAnalyzeResponse,
    RuleIngestApproveResponse,
    RuleManagementActionResponse,
    RuleManagementListResponse,
    RuleVersionInfo,
)
from app.policy_engine import CUSTOM_RULES_PATH, clear_policy_rule_cache

DRAFT_DIR = Path(__file__).resolve().parent.parent / "outputs" / "rule_drafts"

ENTITY_KEYWORDS = {
    "CN_ID": ["身份证", "身份证号", "证件号码", "居民身份证"],
    "PHONE": ["手机号", "电话", "联系方式", "手机号码"],
    "EMAIL": ["邮箱", "电子邮件", "email"],
    "BANK_CARD": ["银行卡", "银行卡号", "银行账户", "卡号", "账户"],
    "ADDRESS_HINT": ["住址", "地址", "定位", "联系地址"],
    "NAME_HINT": ["姓名", "客户名称", "人名", "员工姓名"],
    "PASSWORD_HINT": ["密码", "口令", "凭证", "token", "密钥", "secret"],
    "TRANSACTION": ["交易", "订单", "消费", "金额", "流水"],
}

SCENE_KEYWORDS = {
    "database_export": ["导出", "下载", "报表", "明细", "数据库"],
    "sharing": ["共享", "提供", "传输", "接口", "交换"],
    "testing": ["测试", "开发", "联调", "演示"],
    "outsourcing": ["外包", "委托", "供应商", "第三方"],
    "customer_service": ["客服", "工单", "坐席"],
    "cross_border_transfer": ["跨境", "境外", "海外", "出境"],
    "log_analysis": ["日志", "trace", "debug", "排查"],
    "analytics": ["分析", "建模", "画像", "统计"],
}

ACTION_KEYWORDS = {
    "block": ["禁止", "阻断", "不得", "不应", "严禁"],
    "block_or_mask": ["脱敏后", "加密后", "屏蔽", "掩码"],
    "review": ["复核", "审核", "审批", "评估"],
    "minimize": ["最小化", "必要字段", "字段裁剪", "最小必要"],
    "audit": ["审计", "留痕", "记录"],
}

RISK_KEYWORDS = {
    "high": ["敏感个人信息", "身份证", "银行卡", "跨境", "未成年人", "严禁", "不得", "高风险"],
    "medium": ["个人信息", "联系方式", "邮箱", "地址", "审计", "复核", "审批"],
}

VALID_PARSER_MODES = {"auto", "llm", "heuristic"}
VALID_RISK_LEVELS = {"low", "medium", "high"}
VALID_ENTITIES = set(ENTITY_KEYWORDS)
VALID_SCENES = set(SCENE_KEYWORDS) | {"general"}
VALID_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")


def _split_clauses(text: str) -> List[str]:
    normalized = re.sub(r"\s+", " ", text).strip()
    parts = re.split(r"[。！？!?；;\n]+", normalized)
    clauses = [part.strip(" ：:，,") for part in parts if len(part.strip()) >= 8]
    return clauses[:60]


def _contains_any(text: str, keywords: Iterable[str]) -> bool:
    lower = text.lower()
    return any(keyword.lower() in lower for keyword in keywords)


def _matched_entities(clause: str) -> List[str]:
    return [entity for entity, keywords in ENTITY_KEYWORDS.items() if _contains_any(clause, keywords)]


def _matched_scenes(clause: str) -> List[str]:
    scenes = [scene for scene, keywords in SCENE_KEYWORDS.items() if _contains_any(clause, keywords)]
    return scenes or ["general"]


def _matched_keywords(clause: str) -> List[str]:
    found: List[str] = []
    for keywords in list(ENTITY_KEYWORDS.values()) + list(SCENE_KEYWORDS.values()) + list(ACTION_KEYWORDS.values()):
        for keyword in keywords:
            if keyword.lower() in clause.lower() and keyword not in found:
                found.append(keyword)
    return found[:12]


def _recommended_action(clause: str) -> str:
    for action, keywords in ACTION_KEYWORDS.items():
        if _contains_any(clause, keywords):
            return action
    if _contains_any(clause, ["导出", "共享", "传输", "提供"]):
        return "review_and_minimize"
    return "review"


def _risk_level(clause: str, entities: List[str], action: str) -> str:
    if _contains_any(clause, RISK_KEYWORDS["high"]) or action.startswith("block"):
        return "high"
    if {"CN_ID", "BANK_CARD"} & set(entities):
        return "high"
    if _contains_any(clause, RISK_KEYWORDS["medium"]) or entities:
        return "medium"
    return "low"


def _category(entities: List[str], scenes: List[str]) -> str:
    if "cross_border_transfer" in scenes:
        return "cross_border"
    if "outsourcing" in scenes:
        return "vendor_governance"
    if {"CN_ID", "BANK_CARD"} & set(entities):
        return "sensitive_personal_information"
    if entities:
        return "personal_information"
    return "governance"


def _build_rule_drafts_heuristic(text: str, source_name: str) -> List[RuleDraft]:
    clauses = _split_clauses(text)
    drafts: List[RuleDraft] = []
    seen = set()
    for clause in clauses:
        entities = _matched_entities(clause)
        scenes = _matched_scenes(clause)
        keywords = _matched_keywords(clause)
        action = _recommended_action(clause)
        risk = _risk_level(clause, entities, action)

        if not entities and scenes == ["general"] and risk == "low":
            continue

        stable_key = (tuple(entities), tuple(scenes), action, risk, clause[:48])
        if stable_key in seen:
            continue
        seen.add(stable_key)

        title = clause[:42] + ("..." if len(clause) > 42 else "")
        basis = f"用户上传规则材料：{source_name}"
        drafts.append(
            RuleDraft(
                rule_id=f"custom_{datetime.now().strftime('%Y%m%d')}_{uuid4().hex[:10]}",
                title=title,
                source="custom_upload",
                basis=basis,
                category=_category(entities, scenes),
                scenes=scenes,
                trigger_entities=entities,
                trigger_keywords=keywords,
                recommended_action=action,
                risk_level=risk,
                content=clause,
                confidence="high" if entities or keywords else "medium",
                evidence=clause,
            )
        )
    return drafts


def _as_string_list(value) -> List[str]:
    if isinstance(value, str):
        return [item.strip() for item in re.split(r"[,，、;；\s]+", value) if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _normalize_entities(value) -> List[str]:
    entities: List[str] = []
    for item in _as_string_list(value):
        upper = item.upper()
        matched = upper if upper in VALID_ENTITIES else None
        if not matched:
            for entity, keywords in ENTITY_KEYWORDS.items():
                if item in keywords:
                    matched = entity
                    break
        if matched and matched not in entities:
            entities.append(matched)
    return entities


def _normalize_scenes(value) -> List[str]:
    scenes = []
    for item in _as_string_list(value):
        key = item.lower()
        if key in VALID_SCENES and key not in scenes:
            scenes.append(key)
    return scenes or ["general"]


def _normalize_keywords(value) -> List[str]:
    keywords = []
    for item in _as_string_list(value):
        cleaned = item[:40]
        if cleaned and cleaned not in keywords:
            keywords.append(cleaned)
    return keywords[:12]


def _normalize_action(value) -> str:
    action = str(value or "review").strip().lower()
    action = re.sub(r"[^a-z0-9_]+", "_", action).strip("_")
    if not VALID_ACTION_RE.fullmatch(action):
        return "review"
    return action


def _normalize_llm_row(row: dict, source_name: str) -> Optional[RuleDraft]:
    content = str(row.get("content") or row.get("rule_text") or row.get("evidence") or "").strip()
    if len(content) < 6:
        return None
    entities = _normalize_entities(row.get("trigger_entities") or row.get("entities"))
    scenes = _normalize_scenes(row.get("scenes") or row.get("scene"))
    keywords = _normalize_keywords(row.get("trigger_keywords") or row.get("keywords"))
    action = _normalize_action(row.get("recommended_action") or row.get("action"))

    risk = str(row.get("risk_level") or "").strip().lower()
    if risk not in VALID_RISK_LEVELS:
        risk = _risk_level(content, entities, action)

    title = str(row.get("title") or content[:42]).strip()
    title = title[:42] + ("..." if len(title) > 42 else "")
    category = str(row.get("category") or _category(entities, scenes)).strip()[:60] or _category(entities, scenes)
    confidence = str(row.get("confidence") or "medium").strip().lower()
    if confidence not in {"low", "medium", "high"}:
        confidence = "medium"

    return RuleDraft(
        rule_id=f"custom_{datetime.now().strftime('%Y%m%d')}_{uuid4().hex[:10]}",
        title=title,
        source="custom_upload_llm",
        basis=str(row.get("basis") or f"用户上传规则材料：{source_name}").strip()[:160],
        category=category,
        scenes=scenes,
        trigger_entities=entities,
        trigger_keywords=keywords,
        recommended_action=action,
        risk_level=risk,
        content=content,
        confidence=confidence,
        evidence=str(row.get("evidence") or content).strip()[:500],
    )


def _build_rule_drafts_llm(text: str, source_name: str) -> List[RuleDraft]:
    messages = [
        {
            "role": "system",
            "content": (
                "You are an enterprise privacy policy rule extraction engine. "
                "Return strict JSON only. Do not invent legal sources. "
                "Each output item must be a draft rule for human approval, not an active rule."
            ),
        },
        {
            "role": "user",
            "content": (
                "Extract policy detection rule drafts from the material. Return a strict JSON array. "
                "Each item must include: title, category, scenes, trigger_entities, trigger_keywords, "
                "recommended_action, risk_level, content, confidence, evidence. "
                "Allowed trigger_entities: CN_ID, PHONE, EMAIL, BANK_CARD, ADDRESS_HINT, NAME_HINT, PASSWORD_HINT, TRANSACTION. "
                "Allowed scenes include: database_export, sharing, testing, outsourcing, customer_service, "
                "cross_border_transfer, log_analysis, analytics, general. "
                "risk_level must be low, medium, or high. "
                "Use concise Chinese for title/content/evidence. "
                f"\nsource_name={source_name}\nMATERIAL:\n{text[:12000]}"
            ),
        },
    ]
    rows = _extract_json_array(_generate(messages, max_new_tokens=900))
    drafts = []
    for row in rows[:30]:
        draft = _normalize_llm_row(row, source_name=source_name)
        if draft:
            drafts.append(draft)
    return drafts


def _merge_drafts(primary: List[RuleDraft], secondary: List[RuleDraft]) -> List[RuleDraft]:
    merged: List[RuleDraft] = []
    seen = set()
    for draft in primary + secondary:
        key = (
            tuple(draft.trigger_entities),
            tuple(draft.scenes),
            draft.recommended_action,
            draft.risk_level,
            draft.content[:60],
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(draft)
    return merged[:60]


def _custom_version_dir() -> Path:
    return CUSTOM_RULES_PATH.parent / "custom_policy_rule_versions"


def _custom_manifest_path() -> Path:
    return _custom_version_dir() / "manifest.jsonl"


def _read_jsonl(path: Path) -> List[dict]:
    rows: List[dict] = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
    return rows


def _write_jsonl(path: Path, rows: List[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _snapshot_custom_rules(operation: str, operator: Optional[str] = None) -> RuleVersionInfo:
    version_dir = _custom_version_dir()
    version_dir.mkdir(parents=True, exist_ok=True)
    rows = _read_jsonl(CUSTOM_RULES_PATH)
    version_id = f"rules_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    version_file = version_dir / f"{version_id}.jsonl"
    _write_jsonl(version_file, rows)
    info = RuleVersionInfo(
        version_id=version_id,
        created_at=datetime.now().isoformat(),
        operation=operation,
        operator=operator,
        rule_count=len(rows),
        version_file=str(version_file),
    )
    manifest_path = _custom_manifest_path()
    with manifest_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(info.model_dump(), ensure_ascii=False) + "\n")
    return info


def list_rule_versions() -> List[RuleVersionInfo]:
    versions = []
    for row in _read_jsonl(_custom_manifest_path()):
        try:
            versions.append(RuleVersionInfo(**row))
        except Exception:
            continue
    return sorted(versions, key=lambda item: item.created_at, reverse=True)


def list_custom_rules() -> RuleManagementListResponse:
    rows = _read_jsonl(CUSTOM_RULES_PATH)
    normalized = []
    for row in rows:
        item = dict(row)
        item.setdefault("enabled", True)
        item.setdefault("deleted", False)
        normalized.append(item)
    return RuleManagementListResponse(
        active_rules_file=str(CUSTOM_RULES_PATH),
        rules=normalized,
        versions=list_rule_versions(),
    )


def set_custom_rule_enabled(rule_id: str, enabled: bool, operator: Optional[str] = None) -> RuleManagementActionResponse:
    rows = _read_jsonl(CUSTOM_RULES_PATH)
    found = False
    for row in rows:
        if str(row.get("rule_id")) == rule_id:
            row["enabled"] = enabled
            row["updated_at"] = datetime.now().isoformat()
            row["updated_by"] = operator
            found = True
    if not found:
        raise ValueError(f"规则不存在：{rule_id}")
    version = _snapshot_custom_rules("set_enabled", operator=operator)
    _write_jsonl(CUSTOM_RULES_PATH, rows)
    clear_policy_rule_cache()
    return RuleManagementActionResponse(
        success=True,
        active_rules_file=str(CUSTOM_RULES_PATH),
        rule_count=len(rows),
        version=version,
        message=f"规则 {rule_id} 已{'启用' if enabled else '禁用'}。",
        version_id=version.version_id,
    )


def delete_custom_rule(rule_id: str, operator: Optional[str] = None) -> RuleManagementActionResponse:
    rows = _read_jsonl(CUSTOM_RULES_PATH)
    next_rows = [row for row in rows if str(row.get("rule_id")) != rule_id]
    if len(next_rows) == len(rows):
        raise ValueError(f"规则不存在：{rule_id}")
    version = _snapshot_custom_rules("delete", operator=operator)
    _write_jsonl(CUSTOM_RULES_PATH, next_rows)
    clear_policy_rule_cache()
    return RuleManagementActionResponse(
        success=True,
        active_rules_file=str(CUSTOM_RULES_PATH),
        rule_count=len(next_rows),
        version=version,
        message=f"动态规则 {rule_id} 已删除。",
        version_id=version.version_id,
    )


def rollback_custom_rules(version_id: str, operator: Optional[str] = None) -> RuleManagementActionResponse:
    match = None
    for version in list_rule_versions():
        if version.version_id == version_id:
            match = version
            break
    if match is None:
        raise ValueError(f"版本不存在：{version_id}")

    version_file = Path(match.version_file)
    if not version_file.exists():
        raise ValueError(f"版本文件不存在：{version_file}")

    before = _snapshot_custom_rules("before_rollback", operator=operator)
    rows = _read_jsonl(version_file)
    _write_jsonl(CUSTOM_RULES_PATH, rows)
    clear_policy_rule_cache()
    return RuleManagementActionResponse(
        success=True,
        active_rules_file=str(CUSTOM_RULES_PATH),
        rule_count=len(rows),
        version=before,
        message=f"已回滚到版本 {version_id}。",
        version_id=before.version_id,
    )


def analyze_rule_text(
    text: str,
    source_name: str = "manual_text",
    output_dir: Optional[Path] = None,
    parser_mode: str = "auto",
) -> RuleIngestAnalyzeResponse:
    parser_mode = (parser_mode or "auto").strip().lower()
    warnings: List[str] = []
    if parser_mode not in VALID_PARSER_MODES:
        warnings.append(f"未知解析模式 {parser_mode}，已按 auto 处理。")
        parser_mode = "auto"

    clauses = _split_clauses(text)
    if not clauses:
        warnings.append("未抽取到可用于生成规则的有效句子。")

    heuristic_drafts = _build_rule_drafts_heuristic(text, source_name=source_name)
    llm_drafts: List[RuleDraft] = []
    llm_used = False
    parser_used = "heuristic"

    if parser_mode in {"auto", "llm"}:
        if llm_available():
            try:
                llm_drafts = _build_rule_drafts_llm(text, source_name=source_name)
                llm_used = bool(llm_drafts)
                if not llm_drafts:
                    warnings.append("LLM 未生成有效 JSON 规则草案，已回退启发式解析。")
            except Exception as exc:
                warnings.append(f"LLM 解析失败，已回退启发式解析：{exc}")
        else:
            warnings.append("本地 LLM 不可用，已回退启发式解析。")

    if llm_drafts:
        parser_used = "llm"
        drafts = _merge_drafts(llm_drafts, heuristic_drafts if parser_mode == "auto" else [])
    else:
        drafts = heuristic_drafts

    analysis_id = f"rule_ingest_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    draft_file = None
    if output_dir is not None:
        draft_dir = output_dir / "rule_drafts"
        draft_dir.mkdir(parents=True, exist_ok=True)
        draft_path = draft_dir / f"{analysis_id}.json"
        draft_path.write_text(
            json.dumps(
                {
                    "analysis_id": analysis_id,
                    "source_name": source_name,
                    "parser_mode": parser_mode,
                    "parser_used": parser_used,
                    "llm_used": llm_used,
                    "generated_at": datetime.now().isoformat(),
                    "drafts": [draft.model_dump() for draft in drafts],
                    "warnings": warnings,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        draft_file = str(draft_path)

    return RuleIngestAnalyzeResponse(
        analysis_id=analysis_id,
        source_name=source_name,
        parser_mode=parser_mode,
        parser_used=parser_used,
        llm_used=llm_used,
        text_excerpt=text.strip()[:500],
        rule_count=len(drafts),
        drafts=drafts,
        warnings=warnings,
        draft_file=draft_file,
    )


def approve_rule_drafts(drafts: List[RuleDraft]) -> RuleIngestApproveResponse:
    CUSTOM_RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    version = _snapshot_custom_rules("approve", operator=None)
    existing_ids = set()
    if CUSTOM_RULES_PATH.exists():
        with CUSTOM_RULES_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                rule_id = obj.get("rule_id")
                if rule_id:
                    existing_ids.add(str(rule_id))

    approved: List[str] = []
    with CUSTOM_RULES_PATH.open("a", encoding="utf-8") as f:
        for draft in drafts:
            row = draft.model_dump()
            row.pop("confidence", None)
            row.pop("evidence", None)
            row["enabled"] = True
            row["deleted"] = False
            if row["rule_id"] in existing_ids:
                row["rule_id"] = f"{row['rule_id']}_{uuid4().hex[:6]}"
            row["approved_at"] = datetime.now().isoformat()
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            approved.append(row["rule_id"])
            existing_ids.add(row["rule_id"])

    clear_policy_rule_cache()
    return RuleIngestApproveResponse(
        approved_count=len(approved),
        active_rules_file=str(CUSTOM_RULES_PATH),
        rule_ids=approved,
        version=version,
    )
