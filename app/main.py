import csv
import io
import json
import os
import re
import shutil
import time
from datetime import datetime
from html import escape as html_escape
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from uuid import uuid4

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.audit import init_db, save_log
from app.document_tools import (
    ensure_dir,
    build_bbox_map_from_findings,
    extract_document_text,
    redact_docx_text,
    redact_image_by_bboxes,
    redact_pdf_by_bboxes,
    redact_pdf_by_fragments,
)
from app.llm_adapter import llm_available, warmup_llm
from app.mysql_manager import (
    MySQLManagerError,
    fetch_table_payload,
    list_databases,
    list_tables,
    preview_table,
    setup_demo_database,
    test_connection,
)
from app.models import (
    ActionType,
    AuditInfo,
    BatchItemResult,
    BatchReviewResponse,
    DetectionEngine,
    MySQLCatalogRequest,
    MySQLConnectionConfig,
    MySQLSetupDemoRequest,
    MySQLTableRequest,
    MySQLTableScanRequest,
    ReviewRequest,
    ReviewResponse,
    RuleDraft,
    RuleDeleteRequest,
    RuleIngestApproveRequest,
    RuleIngestApproveResponse,
    RuleIngestAnalyzeResponse,
    RuleManagementActionResponse,
    RuleManagementListResponse,
    RuleRollbackRequest,
    RuleStatusUpdateRequest,
    ServerScanRequest,
    ServerScanResponse,
    StrictLevel,
    TransferMonitorRequest,
    TransferMonitorResponse,
    StructuredReviewResponse,
)
from app.rule_ingest import (
    analyze_rule_text,
    approve_rule_drafts,
    delete_custom_rule,
    list_custom_rules,
    rollback_custom_rules,
    set_custom_rule_enabled,
)
from app.server_scan import run_server_scan
from app.transfer_monitor import run_transfer_monitor
from app.policy_engine import list_policy_knowledge_rules
from app.history import clear_history, list_history, mark_history_failed, mark_history_running, score_from_risk_counts, upsert_history
from app.detectors import detect
from app.service import HIGH_SENS, LOW_SENS, MED_SENS, mask_text, review_text
from app.structured_scan import scan_structured_content, scan_structured_tables


ROOT = Path(__file__).resolve().parent.parent
EXPORT_DIR = ROOT / "outputs"
UPLOAD_DIR = ROOT / "uploads"
RISK_REVIEW_PATH = EXPORT_DIR / "risk_reviews.json"
VALID_JOB_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}
DOC_SUFFIXES = {".pdf", ".docx", ".doc", ".txt", ".csv", ".json", ".jsonl", ".ndjson", ".xlsx", ".xls", ".md", ".html"}
MEDIA_TYPES = {".pdf": "application/pdf", ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".bmp": "image/bmp", ".tif": "image/tiff", ".tiff": "image/tiff"}
ENTITY_LABELS = {
    "CN_ID": "身份证号",
    "NAME_HINT": "姓名",
    "PHONE": "手机号",
    "EMAIL": "邮箱",
    "BANK_CARD": "银行卡",
    "ADDRESS_HINT": "地址",
    "PASSWORD_HINT": "密码",
    "TRANSACTION": "交易信息",
}
DIMENSION_ENTITY_MAP = {
    "identity": ["CN_ID", "NAME_HINT"],
    "contact": ["PHONE", "EMAIL", "ADDRESS_HINT"],
    "financial": ["BANK_CARD"],
    "credentials": ["PASSWORD_HINT"],
    "transaction": ["TRANSACTION"],
}
DIMENSION_LABELS = {
    "identity": "身份类",
    "contact": "联系类",
    "financial": "金融类",
    "credentials": "凭证类",
    "transaction": "交易类",
}

app = FastAPI(title="Personal Info Leakage Review Demo", version="0.4.2")

app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
templates = Jinja2Templates(directory=str(ROOT / "templates"))


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    ensure_dir(str(UPLOAD_DIR))
    if os.getenv("PII_LLM_PRELOAD", "0") == "1" and llm_available():
        warmup_llm()


def build_review_response(req: ReviewRequest) -> ReviewResponse:
    start = time.perf_counter()
    findings, risk_level, decision, engine_used = review_text(
        text=req.text,
        strict_level=req.strict_level,
        entity_types=req.entity_types,
        detection_engine=req.detection_engine,
    )
    masked = mask_text(req.text, findings) if req.action == ActionType.detect_and_mask else None
    latency_ms = int((time.perf_counter() - start) * 1000)

    if engine_used == "presidio":
        model_version = "presidio-custom-zh"
    elif engine_used == "hybrid":
        model_version = "presidio+rule-zh"
    elif engine_used == "llm":
        model_version = "qwen3.5-local"
    else:
        model_version = "rule-engine-only"
    return ReviewResponse(
        decision=decision,
        risk_level=risk_level,
        findings=findings,
        masked_text=masked,
        audit=AuditInfo(
            rule_version="v0.4.2-cn-rules",
            model_version=model_version,
            latency_ms=latency_ms,
        ),
    )


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/review", response_model=ReviewResponse)
def api_review(req: ReviewRequest):
    history_id = req.source_system or f"single_review_{req.doc_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    mark_history_running(history_id, "单条审核", req.doc_id)
    try:
        resp = build_review_response(req)
        save_log(req, resp)
        req.source_system = history_id
        _append_single_review_history(req, resp)
        return resp
    except Exception as exc:
        mark_history_failed(history_id, str(exc))
        raise


def _safe_artifact_id(value: str, prefix: str = "masked") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(value or "")).strip("_")
    return (cleaned or f"{prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}")[:120]


def _write_masked_text_download(row_id: str, title: str, masked_text: Optional[str]) -> Optional[dict]:
    if not masked_text:
        return None
    file_id = _safe_artifact_id(f"{row_id}_masked", prefix="masked")
    target = EXPORT_DIR / f"{file_id}.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(masked_text, encoding="utf-8")
    return {"label": title or "下载掩码结果", "url": f"/api/review/masked/{file_id}/download", "type": "masked_text"}


def _dimension_keys(dimensions: Optional[List[str]]) -> List[str]:
    selected = []
    for raw in dimensions or DIMENSION_ENTITY_MAP.keys():
        key = str(raw).strip().lower()
        if key in DIMENSION_ENTITY_MAP and key not in selected:
            selected.append(key)
    return selected or list(DIMENSION_ENTITY_MAP.keys())


def _entity_dimension(entity: str) -> Optional[str]:
    for dimension, entities in DIMENSION_ENTITY_MAP.items():
        if entity in entities:
            return dimension
    return None


def _dimension_hit_rows(hit_counts: dict, dimensions: Optional[List[str]] = None) -> List[dict]:
    return [
        {
            "dimension": key,
            "label": DIMENSION_LABELS.get(key, key),
            "count": int(hit_counts.get(key, 0) or 0),
        }
        for key in _dimension_keys(dimensions)
    ]


def _mysql_dimension_hits(columns: List, dimensions: Optional[List[str]] = None) -> List[dict]:
    counts = {key: 0 for key in _dimension_keys(dimensions)}
    for col in columns:
        weight = max(1, len(getattr(col, "sample_hits", []) or []))
        for entity in getattr(col, "detected_entities", []) or []:
            dimension = _entity_dimension(str(entity))
            if dimension in counts:
                counts[dimension] += weight
    return _dimension_hit_rows(counts, dimensions)


def _server_dimension_hits(response: ServerScanResponse) -> List[dict]:
    dimensions = response.requested_dimensions or None
    counts = {key: 0 for key in _dimension_keys(dimensions)}
    for resource in response.resources:
        for sample in resource.finding_samples or []:
            raw_entity = str(sample.get("entity_type") or "")
            entities = [item.strip() for item in raw_entity.split(",") if item.strip()]
            for entity in entities:
                dimension = _entity_dimension(entity)
                if dimension in counts:
                    counts[dimension] += 1
    return _dimension_hit_rows(counts, dimensions)


def _structured_rule_counts(response: StructuredReviewResponse) -> dict:
    counts = {}
    for table in response.tables:
        hit_weight = max(
            1,
            sum(max(1, len(col.sample_hits)) for col in table.columns if col.detected_entities or col.sample_hits),
        )
        if table.policy_hits:
            for rule in table.policy_hits:
                basis = rule.basis or rule.title or rule.rule_id
                if basis:
                    counts[basis] = counts.get(basis, 0) + hit_weight
            continue
        for basis in table.compliance_basis:
            if basis:
                counts[basis] = counts.get(basis, 0) + hit_weight
    return counts


def _finding_risk_level(entity_type: str) -> str:
    if entity_type in HIGH_SENS:
        return "high"
    if entity_type in MED_SENS:
        return "medium"
    if entity_type in LOW_SENS:
        return "low"
    return "low"


def _risk_counts_from_findings(findings: List[dict]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        entity = finding.get("entity_type") if isinstance(finding, dict) else getattr(finding, "entity_type", "")
        counts[_finding_risk_level(str(entity))] += 1
    return counts


def _rule_hit_counts_from_bases(bases: List[str], hit_count: int) -> dict:
    counts = {}
    if hit_count <= 0:
        return counts
    for basis in bases:
        key = str(basis).strip()
        if key:
            counts[key] = counts.get(key, 0) + hit_count
    return counts


def _merge_rule_hit_counts(groups: List[dict]) -> dict:
    merged = {}
    for group in groups:
        if not isinstance(group, dict):
            continue
        for basis, count in group.items():
            try:
                merged[str(basis)] = merged.get(str(basis), 0) + int(count or 0)
            except (TypeError, ValueError):
                continue
    return merged


def _finding_samples_from_findings(findings: List[dict], bases: Optional[List[str]] = None, limit: int = 10) -> List[dict]:
    samples = []
    for finding in findings[:limit]:
        entity = str(finding.get("entity_type", ""))
        samples.append({
            "entity_type": entity,
            "risk_level": _finding_risk_level(entity),
            "text_fragment": finding.get("text_fragment", ""),
            "reason": finding.get("reason", ""),
            "basis": list(bases or [])[:3],
            **({"page": finding.get("page")} if finding.get("page") is not None else {}),
        })
    return samples

def _risk_rank(level: str) -> int:
    return {"low": 0, "medium": 1, "high": 2}.get(level, 0)


def _risk_counts_from_levels(levels: List[str]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for level in levels:
        if level in counts:
            counts[level] += 1
    return counts


def _report_for_risk(risk: str, high_text: str, medium_text: str, low_text: str) -> str:
    if risk == "high":
        return high_text
    if risk == "medium":
        return medium_text
    return low_text


def _append_single_review_history(req: ReviewRequest, resp: ReviewResponse) -> None:
    report = _report_for_risk(
        resp.risk_level,
        "单条文本存在高风险个人信息，建议阻断原文输出，先完成脱敏、最小化和审批。",
        "单条文本存在中风险个人信息，建议进入人工复核，确认业务必要性后再放行。",
        "单条文本未发现明显高风险个人信息，可放行并保留审计记录。",
    )
    all_findings = [finding.model_dump() for finding in resp.findings]
    bases = ["《个人信息保护法》第二十八条" if finding.entity_type in HIGH_SENS else "《个人信息保护法》第六条" for finding in resp.findings]
    rule_hit_counts = _rule_hit_counts_from_bases(bases, len(resp.findings))
    reason = "；".join([f"{basis} 命中 {count} 次" for basis, count in rule_hit_counts.items()]) or "未命中需过滤的敏感信息。"
    row_id = req.source_system or f"single_review_{req.doc_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    risk_counts = _risk_counts_from_findings(all_findings)
    score = score_from_risk_counts(risk_counts)
    downloads = []
    masked_download = _write_masked_text_download(row_id, "下载掩码文本", resp.masked_text)
    if masked_download:
        downloads.append(masked_download)
    upsert_history(
        {
            "id": row_id,
            "task": "单条审核",
            "title": req.doc_id,
            "status": "评测完成",
            "risk": resp.risk_level,
            "risk_counts": risk_counts,
            "score": score,
            "decision": resp.decision,
            "summary": f"命中 {len(resp.findings)} 项敏感信息",
            "recommendation": report,
            "detail": {
                "report": report,
                "reason": reason,
                "rule_hit_counts": rule_hit_counts,
                "finding_samples": _finding_samples_from_findings(all_findings, bases),
                "downloads": downloads,
                "metrics": [
                    {"label": "文档ID", "value": req.doc_id},
                    {"label": "严格级别", "value": req.strict_level.value},
                    {"label": "检测引擎", "value": req.detection_engine.value},
                    {"label": "实际引擎", "value": resp.audit.model_version},
                    {"label": "耗时", "value": f"{resp.audit.latency_ms} ms"},
                    {"label": "命中数量", "value": len(resp.findings)},
                ],
                "items": [
                    f"{finding.entity_type}：{finding.score} / {finding.reason}"
                    for finding in resp.findings
                ],
                "raw": {
                    "request": req.model_dump(exclude={"text"}),
                    "response": resp.model_dump(),
                },
            },
        }
    )


def _aggregate_document_review(
    doc_id: str,
    pages: List[dict],
    strict_level: StrictLevel,
    action: ActionType,
    detection_engine: DetectionEngine,
    entity_types: Optional[List[str]] = None,
    source_system: str = "document_upload",
    operator: str = "system",
):
    per_page_results = []
    all_findings = []
    highest_risk = "low"
    decision = "pass"
    masked_preview_parts = []

    for page in pages:
        page_no = int(page["page"])
        page_text = page.get("text", "")
        if not page_text.strip():
            continue

        req = ReviewRequest(
            doc_id=f"{doc_id}_p{page_no}",
            text=page_text,
            language="zh-CN",
            scene="document",
            strict_level=strict_level,
            action=action,
            detection_engine=detection_engine,
            entity_types=entity_types,
            source_system=source_system,
            operator=operator,
        )
        resp = build_review_response(req)
        save_log(req, resp)

        if _risk_rank(resp.risk_level) > _risk_rank(highest_risk):
            highest_risk = resp.risk_level
        if resp.decision == "review":
            decision = "review"

        per_page_results.append(
            {
                "page": page_no,
                "risk_level": resp.risk_level,
                "decision": resp.decision,
                "findings": [f.model_dump() for f in resp.findings],
            }
        )

        all_findings.extend([{**f.model_dump(), "page": page_no} for f in resp.findings])
        if resp.masked_text:
            masked_preview_parts.append(f"[Page {page_no}] {resp.masked_text[:400]}")

    return {
        "decision": decision,
        "risk_level": highest_risk,
        "total_pages": len(pages),
        "findings_count": len(all_findings),
        "findings": all_findings,
        "per_page": per_page_results,
        "masked_preview": "\n".join(masked_preview_parts[:6]),
    }


def _document_risk_counts(document_result: dict) -> dict:
    return _risk_counts_from_findings(document_result.get("findings", []))


def _append_document_review_history(document_result: dict) -> None:
    risk = str(document_result.get("risk_level", "low"))
    report = _report_for_risk(
        risk,
        "文档存在高风险个人信息，建议下载脱敏版本后再对外流转。",
        "文档存在中风险个人信息，建议复核命中页并限制外发范围。",
        "文档未发现明显高风险个人信息，可保留审计记录后放行。",
    )
    all_findings = list(document_result.get("findings", []))
    bases = ["《个人信息保护法》第二十八条", "《个人信息保护法》第六条"] if all_findings else []
    rule_hit_counts = _rule_hit_counts_from_bases(bases, len(all_findings))
    reason = "；".join([f"{basis} 命中 {count} 次" for basis, count in rule_hit_counts.items()]) or "未命中需过滤的敏感信息。"
    risk_counts = _document_risk_counts(document_result)
    score = score_from_risk_counts(risk_counts)
    downloads = []
    if document_result.get("redacted_file"):
        downloads.append({"label": "下载脱敏文件", "url": document_result.get("redacted_file"), "type": "redacted_file"})
    elif document_result.get("masked_preview"):
        masked_download = _write_masked_text_download(
            document_result.get("history_id") or document_result.get("doc_id") or "document_review",
            "下载掩码预览",
            document_result.get("masked_preview"),
        )
        if masked_download:
            downloads.append(masked_download)
    upsert_history(
        {
            "id": document_result.get("history_id") or f"document_review_{document_result.get('doc_id')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}",
            "task": "文档审核",
            "title": document_result.get("task_name") or document_result.get("file_name") or document_result.get("doc_id"),
            "status": "评测完成",
            "risk": risk,
            "risk_counts": risk_counts,
            "score": score,
            "decision": document_result.get("decision", "review"),
            "summary": f"共 {document_result.get('total_pages', 0)} 页，命中 {document_result.get('findings_count', 0)} 项",
            "recommendation": report,
            "detail": {
                "report": report,
                "reason": reason,
                "rule_hit_counts": rule_hit_counts,
                "finding_samples": _finding_samples_from_findings(all_findings, bases),
                "downloads": downloads,
                "metrics": [
                    {"label": "文档ID", "value": document_result.get("doc_id", "-")},
                    {"label": "文件名", "value": document_result.get("file_name", "-")},
                    {"label": "文件类型", "value": document_result.get("file_type", "-")},
                    {"label": "页数", "value": document_result.get("total_pages", 0)},
                    {"label": "命中数量", "value": document_result.get("findings_count", 0)},
                    {"label": "脱敏文件", "value": document_result.get("redacted_file") or "-"},
                ],
                "items": [
                    f"Page {page.get('page')}：{page.get('risk_level')} / findings={len(page.get('findings', []))}"
                    for page in document_result.get("per_page", [])
                ],
                "raw": document_result,
            },
        }
    )


@app.post("/api/review/document")
async def api_review_document(
    file: UploadFile = File(...),
    strict_level: StrictLevel = Form(StrictLevel.medium),
    action: ActionType = Form(ActionType.detect_and_mask),
    detection_engine: DetectionEngine = Form(DetectionEngine.auto),
    entity_types: Optional[List[str]] = Form(None),
    generate_redacted_file: bool = Form(True),
    task_name: str = Form(""),
    history_id: str = Form(""),
    enable_ocr: bool = Form(True),
    ocr_engine: str = Form("paddleocr"),
):
    hid = history_id or f"document_review_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    mark_history_running(hid, "文档审核", task_name.strip() or file.filename or "文档审核")
    try:
        if not file.filename:
            raise HTTPException(status_code=400, detail="Missing filename")

        suffix = Path(file.filename).suffix.lower()
        doc_id = f"doc_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
        upload_path = UPLOAD_DIR / f"{doc_id}{suffix}"

        with upload_path.open("wb") as f:
            shutil.copyfileobj(file.file, f)

        pages, warnings = extract_document_text(str(upload_path), enable_ocr=enable_ocr, ocr_engine=ocr_engine)
        result = _aggregate_document_review(
            doc_id=doc_id,
            pages=pages,
            strict_level=strict_level,
            action=action,
            detection_engine=detection_engine,
            entity_types=entity_types,
        )

        redacted_file = None
        redaction_stats = None
        if generate_redacted_file and result["findings_count"] > 0:
            if suffix == ".pdf":
                out_path = EXPORT_DIR / f"{doc_id}_redacted.pdf"
                page_bbox_map = build_bbox_map_from_findings(pages, result["findings"])
                if page_bbox_map:
                    redaction_stats = redact_pdf_by_bboxes(str(upload_path), str(out_path), page_bbox_map)
                    warnings.append("PDF redaction applied using OCR bounding boxes.")
                else:
                    frag_map = {}
                    for item in result["findings"]:
                        frag_map.setdefault(int(item["page"]), []).append(item["text_fragment"])
                    redaction_stats = redact_pdf_by_fragments(str(upload_path), str(out_path), frag_map)
                    warnings.append("PDF redaction applied using text fragment search.")
                redacted_file = f"/api/review/document/{doc_id}/download"
            elif suffix == ".docx":
                out_path = EXPORT_DIR / f"{doc_id}_redacted.docx"
                redaction_stats = redact_docx_text(
                    str(upload_path),
                    str(out_path),
                    strict_level.value,
                    detection_engine.value,
                )
                warnings.append("DOCX redaction applied using paragraph-level text masking.")
                redacted_file = f"/api/review/document/{doc_id}/download"
            elif suffix in IMAGE_SUFFIXES:
                out_path = EXPORT_DIR / f"{doc_id}_redacted{suffix}"
                page_bbox_map = build_bbox_map_from_findings(pages, result["findings"])
                image_bboxes = page_bbox_map.get(1, []) if page_bbox_map else []
                if image_bboxes:
                    redaction_stats = redact_image_by_bboxes(str(upload_path), str(out_path), image_bboxes)
                    warnings.append("Image redaction applied using OCR bounding boxes.")
                    redacted_file = f"/api/review/document/{doc_id}/download"
                else:
                    warnings.append("Image redaction skipped: OCR bounding boxes unavailable.")

        document_result = {
            "history_id": hid,
            "doc_id": doc_id,
            "file_name": file.filename,
            "task_name": task_name.strip() or file.filename,
            "file_type": suffix,
            "decision": result["decision"],
            "risk_level": result["risk_level"],
            "total_pages": result["total_pages"],
            "findings_count": result["findings_count"],
            "masked_preview": result["masked_preview"],
            "warnings": warnings,
            "redacted_file": redacted_file,
            "redaction_stats": redaction_stats,
            "per_page": result["per_page"],
            "findings": result.get("findings", []),
        }
        _append_document_review_history(document_result)
        return document_result
    except HTTPException as exc:
        mark_history_failed(hid, exc.detail)
        raise
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


@app.get("/api/review/document/{doc_id}/download")
def api_download_redacted_document(doc_id: str):
    if not VALID_JOB_RE.fullmatch(doc_id):
        raise HTTPException(status_code=400, detail="Invalid doc_id")

    matches = sorted(EXPORT_DIR.glob(f"{doc_id}_redacted.*"))
    if not matches:
        raise HTTPException(status_code=404, detail="Redacted file not found")

    target = matches[0]
    media_type = MEDIA_TYPES.get(target.suffix.lower(), "application/octet-stream")
    return FileResponse(path=str(target), media_type=media_type, filename=target.name)


@app.get("/api/review/masked/{file_id}/download")
def api_download_masked_text(file_id: str):
    if not VALID_JOB_RE.fullmatch(file_id):
        raise HTTPException(status_code=400, detail="Invalid file_id")
    target = EXPORT_DIR / f"{file_id}.txt"
    if not target.exists():
        raise HTTPException(status_code=404, detail="Masked file not found")
    return FileResponse(path=str(target), media_type="text/plain; charset=utf-8", filename=target.name)


@app.post("/api/llm/warmup")
def api_llm_warmup():
    if not llm_available():
        raise HTTPException(status_code=400, detail="LLM not available or CUDA not ready")
    return warmup_llm()


def parse_batch_file(name: str, raw: str) -> List[Tuple[str, str]]:
    suffix = Path(name).suffix.lower()
    items: List[Tuple[str, str]] = []

    if suffix == ".txt":
        for idx, line in enumerate(raw.splitlines(), start=1):
            text = line.strip()
            if text:
                items.append((f"txt_{idx}", text))
    elif suffix == ".csv":
        reader = csv.DictReader(io.StringIO(raw))
        if not reader.fieldnames or "text" not in reader.fieldnames:
            raise HTTPException(status_code=400, detail="CSV must contain a 'text' column")
        for idx, row in enumerate(reader, start=1):
            text = (row.get("text") or "").strip()
            if not text:
                continue
            doc_id = (row.get("doc_id") or f"csv_{idx}").strip()
            items.append((doc_id, text))
    elif suffix in {".json", ".jsonl", ".ndjson"}:
        if suffix == ".json":
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid JSON: {exc}")
            if not isinstance(data, list):
                raise HTTPException(status_code=400, detail="JSON file must be an array")
            for idx, obj in enumerate(data, start=1):
                if not isinstance(obj, dict):
                    continue
                text = str(obj.get("text", "")).strip()
                if not text:
                    continue
                doc_id = str(obj.get("doc_id", f"json_{idx}")).strip()
                items.append((doc_id, text))
        else:
            for idx, line in enumerate(raw.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                text = str(obj.get("text", "")).strip()
                if not text:
                    continue
                doc_id = str(obj.get("doc_id", f"jsonl_{idx}")).strip()
                items.append((doc_id, text))
    else:
        raise HTTPException(status_code=400, detail="Unsupported file type. Use .txt/.csv/.json/.jsonl")

    if not items:
        raise HTTPException(status_code=400, detail="No valid text records found")
    return items


def write_exports(job_id: str, detailed_results: List[dict]) -> Tuple[Path, Path]:
    json_path = EXPORT_DIR / f"{job_id}.json"
    csv_path = EXPORT_DIR / f"{job_id}.csv"

    json_path.write_text(
        json.dumps({"job_id": job_id, "created_at": datetime.now().isoformat(), "results": detailed_results}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["doc_id", "decision", "risk_level", "finding_count", "masked_text", "entities"])
        for r in detailed_results:
            entities = ",".join(sorted({x["entity_type"] for x in r["findings"]}))
            writer.writerow([
                r["doc_id"],
                r["decision"],
                r["risk_level"],
                len(r["findings"]),
                r.get("masked_text") or "",
                entities,
            ])

    return json_path, csv_path


def _append_batch_review_history(resp: BatchReviewResponse, task_name: str = "", history_id: str = "") -> None:
    risk = _risk_from_counts(resp.high, resp.medium)
    report = _report_for_risk(
        risk,
        "批量任务存在高风险记录，建议优先过滤高风险记录，仅导出脱敏结果。",
        "批量任务存在中风险记录，建议复核中风险记录后再导出。",
        "批量任务未发现明显高风险记录，可导出结果并保留审计。",
    )
    reason = f"批量记录风险统计：高风险 {resp.high} 条，中风险 {resp.medium} 条，低风险 {resp.low} 条。"
    risk_counts = {"high": resp.high, "medium": resp.medium, "low": resp.low}
    score = score_from_risk_counts(risk_counts)
    decision = "review" if resp.high > 0 or resp.medium > 0 else "pass"
    downloads = [
        {"label": "下载掩码结果 CSV", "url": resp.export_csv, "type": "masked_csv"},
        {"label": "下载结构化结果 JSON", "url": resp.export_json, "type": "masked_json"},
    ]
    upsert_history(
        {
            "id": history_id or f"batch_review_{resp.job_id}",
            "task": "批量审核",
            "title": task_name.strip() or resp.job_id,
            "status": "评测完成",
            "risk": risk,
            "risk_counts": risk_counts,
            "score": score,
            "decision": decision,
            "summary": f"总数 {resp.total}，高/中/低 {resp.high}/{resp.medium}/{resp.low}",
            "recommendation": report,
            "detail": {
                "report": report,
                "reason": reason,
                "downloads": downloads,
                "metrics": [
                    {"label": "任务ID", "value": resp.job_id},
                    {"label": "记录总数", "value": resp.total},
                    {"label": "高/中/低", "value": f"{resp.high}/{resp.medium}/{resp.low}"},
                    {"label": "JSON导出", "value": resp.export_json},
                    {"label": "CSV导出", "value": resp.export_csv},
                ],
                "items": [
                    f"{item.doc_id}：{item.risk_level} / {item.decision} / findings={item.finding_count}"
                    for item in resp.results[:100]
                ],
                "raw": resp.model_dump(),
            },
        }
    )


def process_batch(
    filename: str,
    content: str,
    strict_level: StrictLevel,
    action: ActionType,
    detection_engine: DetectionEngine,
    scene: str,
    source_system: str,
    operator: str,
    task_name: str = "",
    entity_types: Optional[List[str]] = None,
    history_id: str = "",
) -> BatchReviewResponse:
    records = parse_batch_file(filename, content)

    detailed_results = []
    results = []
    risk_stat = {"low": 0, "medium": 0, "high": 0}
    for doc_id, text in records:
        req = ReviewRequest(
            doc_id=doc_id,
            text=text,
            language="zh-CN",
            scene=scene,
            strict_level=strict_level,
            action=action,
            detection_engine=detection_engine,
            entity_types=entity_types,
            source_system=source_system,
            operator=operator,
        )
        resp = build_review_response(req)
        save_log(req, resp)

        risk_stat[resp.risk_level] += 1
        results.append(
            BatchItemResult(
                doc_id=doc_id,
                decision=resp.decision,
                risk_level=resp.risk_level,
                finding_count=len(resp.findings),
                masked_text=resp.masked_text,
            )
        )
        row = resp.model_dump()
        row["doc_id"] = doc_id
        row["source_text"] = text
        detailed_results.append(row)

    job_id = f"batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    write_exports(job_id, detailed_results)

    response = BatchReviewResponse(
        job_id=job_id,
        total=len(results),
        high=risk_stat["high"],
        medium=risk_stat["medium"],
        low=risk_stat["low"],
        results=results,
        export_json=f"/api/review/batch/{job_id}/export?format=json",
        export_csv=f"/api/review/batch/{job_id}/export?format=csv",
    )
    _append_batch_review_history(response, task_name=task_name, history_id=history_id)
    return response


@app.post("/api/review/batch", response_model=BatchReviewResponse)
async def api_review_batch(
    file: UploadFile = File(...),
    strict_level: StrictLevel = Form(StrictLevel.medium),
    action: ActionType = Form(ActionType.detect_and_mask),
    detection_engine: DetectionEngine = Form(DetectionEngine.auto),
    entity_types: Optional[List[str]] = Form(None),
    scene: str = Form("general"),
    source_system: str = Form("batch_upload"),
    operator: str = Form("system"),
    task_name: str = Form(""),
    history_id: str = Form(""),
):
    hid = history_id or f"batch_review_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    mark_history_running(hid, "批量审核", task_name.strip() or file.filename or "批量审核")
    try:
        content = (await file.read()).decode("utf-8", errors="ignore")
        return process_batch(
            filename=file.filename or "batch.txt",
            content=content,
            strict_level=strict_level,
            action=action,
            detection_engine=detection_engine,
            scene=scene,
            source_system=source_system,
            operator=operator,
            task_name=task_name,
            entity_types=entity_types,
            history_id=hid,
        )
    except HTTPException as exc:
        mark_history_failed(hid, exc.detail)
        raise
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


@app.get("/api/review/batch/{job_id}/export")
def api_export_batch(job_id: str, format: str = Query("json", pattern="^(json|csv)$")):
    if not VALID_JOB_RE.fullmatch(job_id):
        raise HTTPException(status_code=400, detail="Invalid job_id")

    ext = "json" if format == "json" else "csv"
    target = EXPORT_DIR / f"{job_id}.{ext}"
    if not target.exists():
        raise HTTPException(status_code=404, detail="Export file not found")

    media = "application/json" if ext == "json" else "text/csv"
    return FileResponse(path=str(target), media_type=media, filename=target.name)


@app.post("/api/review/structured", response_model=StructuredReviewResponse)
async def api_review_structured(
    file: UploadFile = File(...),
    use_llm: bool = Form(True),
    scene: str = Form("database_export"),
    task_name: str = Form(""),
    history_id: str = Form(""),
):
    hid = history_id or f"structured_review_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    title = task_name.strip() or file.filename or "结构化数据审核"
    mark_history_running(hid, "结构化审核", title)
    raw = await file.read()
    try:
        response = scan_structured_content(
            source_name=file.filename or "structured.sql",
            raw_bytes=raw,
            use_llm=use_llm,
            scene=scene,
        )
        _append_mysql_scan_history(response, task_name=title, dimensions=None, history_id=hid)
        return response
    except ValueError as exc:
        mark_history_failed(hid, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


def _mask_mysql_preview_rows(preview: dict) -> dict:
    masked_rows = []
    for row in preview.get("rows", []):
        masked = {}
        for column, value in row.items():
            text_value = "" if value is None else str(value)
            masked[column] = mask_text(text_value, detect(text_value)) if text_value else ""
        masked_rows.append(masked)
    return {
        "database": preview.get("database"),
        "table": preview.get("table"),
        "columns": preview.get("columns", []),
        "rows": masked_rows,
        "row_count": preview.get("row_count", 0),
        "preview_limit": preview.get("preview_limit", 0),
    }


@app.post("/api/db/mysql/test")
def api_mysql_test(req: MySQLConnectionConfig):
    try:
        return test_connection(req.model_dump())
    except MySQLManagerError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/db/mysql/setup-demo")
def api_mysql_setup_demo(req: MySQLSetupDemoRequest):
    try:
        return setup_demo_database(req.model_dump(), database_name=req.database_name)
    except MySQLManagerError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/db/mysql/catalog")
def api_mysql_catalog(req: MySQLCatalogRequest):
    try:
        payload = {
            "databases": list_databases(req.model_dump(), include_system=req.include_system),
            "database": req.database,
            "tables": [],
        }
        if req.database:
            payload["tables"] = list_tables(req.model_dump(), req.database)
        return payload
    except MySQLManagerError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/db/mysql/preview")
def api_mysql_preview(req: MySQLTableRequest):
    try:
        return preview_table(req.model_dump(), database=req.database, table=req.table, limit=req.limit)
    except MySQLManagerError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/db/mysql/masked-preview")
def api_mysql_masked_preview(req: MySQLTableRequest):
    try:
        preview = preview_table(req.model_dump(), database=req.database, table=req.table, limit=req.limit)
        return _mask_mysql_preview_rows(preview)
    except MySQLManagerError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _default_mysql_asset_config() -> Dict:
    return {
        "host": os.getenv("PII_ASSET_MYSQL_HOST", "127.0.0.1"),
        "port": int(os.getenv("PII_ASSET_MYSQL_PORT", "23306")),
        "user": os.getenv("PII_ASSET_MYSQL_USER", "root"),
        "password": os.getenv("PII_ASSET_MYSQL_PASSWORD", "root123"),
        "database": os.getenv("PII_ASSET_MYSQL_DATABASE", "privacy_lab"),
    }


def _load_reviewed_risks() -> Dict:
    if not RISK_REVIEW_PATH.exists():
        return {}
    try:
        data = json.loads(RISK_REVIEW_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_reviewed_risks(data: Dict) -> None:
    RISK_REVIEW_PATH.parent.mkdir(parents=True, exist_ok=True)
    RISK_REVIEW_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _file_asset_inventory(root: Path) -> Dict:
    counts = {"document": 0, "image": 0}
    assets = {"document": [], "image": []}
    excluded = {".git", ".omx", "__pycache__", "env", "model", ".deploy_backups", "node_modules"}
    max_items = 300
    try:
        for current_root, dirnames, filenames in os.walk(root):
            dirnames[:] = [name for name in dirnames if name not in excluded and not name.startswith(".")]
            for filename in filenames:
                suffix = Path(filename).suffix.lower()
                kind = "image" if suffix in IMAGE_SUFFIXES else "document" if suffix in DOC_SUFFIXES else ""
                if not kind:
                    continue
                counts[kind] += 1
                if len(assets[kind]) < max_items:
                    path = Path(current_root) / filename
                    assets[kind].append(
                        {
                            "id": str(path),
                            "name": filename,
                            "type": "图片" if kind == "image" else "文档",
                            "suffix": suffix,
                            "path": str(path),
                        }
                    )
    except Exception:
        pass
    return {"counts": counts, "assets": assets}


def _entity_label(entity_type: str) -> str:
    return ENTITY_LABELS.get(str(entity_type or "").strip(), str(entity_type or "").strip() or "命中字段")


def _compact_text(value: str, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) <= limit:
        return text
    return f"{text[:limit]}..."


def _line_context_around(text: str, needle: str) -> str:
    text = str(text or "")
    needle = str(needle or "").strip()
    if not text:
        return ""
    candidates = [needle]
    if "..." in needle:
        candidates.append(needle.split("...", 1)[0])
    candidates.extend([part for part in re.split(r"[，。,；;：:\\s]+", needle) if len(part) >= 6])
    idx = -1
    for candidate in candidates:
        if not candidate:
            continue
        idx = text.find(candidate)
        if idx >= 0:
            break
    if idx < 0:
        return _compact_text(text[:500])
    start = text.rfind("\n", 0, idx)
    end = text.find("\n", idx)
    start = 0 if start < 0 else start + 1
    end = len(text) if end < 0 else end
    line = text[start:end].strip()
    if len(line) < 40:
        window_start = max(0, idx - 120)
        window_end = min(len(text), idx + max(len(needle), 40) + 120)
        line = text[window_start:window_end].strip()
    return _compact_text(line, 420)


def _source_context_for_asset(asset: str, value: str, fallback: str = "") -> str:
    path = Path(str(asset or ""))
    if not path.exists() or not path.is_file():
        return _compact_text(fallback or value, 420)
    try:
        if path.stat().st_size > 6 * 1024 * 1024:
            return _compact_text(fallback or value, 420)
        text = path.read_text(encoding="utf-8-sig", errors="ignore")
    except Exception:
        return _compact_text(fallback or value, 420)
    return _line_context_around(text, value) or _compact_text(fallback or value, 420)


def _matches_from_context(context: str, entity_types: str, fallback_value: str, risk: str) -> List[Dict]:
    entities = [item.strip() for item in str(entity_types or "").split(",") if item.strip()]
    allowed = entities or None
    matches: List[Dict] = []
    try:
        for finding in detect(context or fallback_value or "", entity_types=allowed):
            text = str(getattr(finding, "text_fragment", "") or "").strip()
            if not text:
                continue
            matches.append({"text": text, "risk": risk, "entity": getattr(finding, "entity_type", ""), "label": _entity_label(getattr(finding, "entity_type", ""))})
    except Exception:
        matches = []
    if not matches and fallback_value:
        entity = entities[0] if entities else ""
        matches.append({"text": str(fallback_value).strip(), "risk": risk, "entity": entity, "label": _entity_label(entity)})

    deduped: List[Dict] = []
    seen = set()
    for match in matches:
        key = (match.get("entity"), match.get("text"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(match)
    return deduped[:8]


def _field_display_from_matches(matches: List[Dict], fallback_field: str, fallback_value: str) -> str:
    if matches:
        parts = [f"{match.get('label') or _entity_label(match.get('entity'))}：{match.get('text')}" for match in matches if match.get("text")]
        if parts:
            return "；".join(parts[:4])
    label = _entity_label(fallback_field)
    value = str(fallback_value or "").strip()
    return f"{label}：{value}" if value else label


def _sample_from_match(
    asset: str,
    field: str,
    value: str,
    risk: str,
    rule: str,
    context: str,
    sensitive_type: str = "敏感个人信息",
    matches: Optional[List[Dict]] = None,
    source_text: str = "",
) -> Dict:
    value = str(value or "").strip()
    field = str(field or "命中内容")
    context = str(context or "").strip()
    matches = matches or [{"text": value or field, "risk": risk, "entity": field, "label": _entity_label(field)}]
    if source_text:
        source_text = str(source_text)
    elif value and value in context:
        source_text = context
    elif value:
        source_text = f"{field}：{value}。{context}" if context else f"{field}：{value}"
    else:
        source_text = context or field
    return {
        "asset": asset,
        "field": field,
        "value": value or field,
        "risk": risk,
        "rule": rule,
        "context": context or source_text,
        "sensitive_type": sensitive_type,
        "source_text": source_text,
        "matches": matches,
    }


def _asset_history_rows(mode: str) -> List[Dict]:
    rows = list_history(limit=200).get("rows", [])
    database_tasks = {"数据库扫描", "结构化审核"}
    server_tasks = {"服务器扫描"}
    review_tasks = {"单条审核", "文档审核", "批量审核", "多条审核"}
    filtered: List[Dict] = []
    for row in rows:
        task = str(row.get("task") or "")
        if task in database_tasks:
            row_mode = "database"
        elif task in server_tasks:
            row_mode = "server"
        elif task in review_tasks:
            # Historical review tasks predate mode isolation and belonged to the server workbench.
            row_mode = str(row.get("workbench_mode") or "server")
        else:
            continue
        if row_mode == mode:
            filtered.append(row)
    return filtered


def _workbench_status(row: Dict) -> str:
    status = str(row.get("status") or "")
    decision = str(row.get("decision") or "")
    task = str(row.get("task") or "")
    if task in {"单条审核", "文档审核", "批量审核", "多条审核"}:
        if status in {"评测中", "审查中"} or decision == "running":
            return "审查中"
        if status in {"评测完成", "审查完成"} and decision != "failed":
            return "审查完成"
        return "待审查"
    if status in {"评测中", "审查中"} or decision == "running":
        return "审查中"
    if status in {"评测完成", "审查完成"} and decision != "failed":
        return "审查完成"
    return "待审查"


def _workbench_asset_type(row: Dict) -> Tuple[str, str]:
    task = str(row.get("task") or "")
    title = str(row.get("title") or "").lower()
    detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
    raw = detail.get("raw") if isinstance(detail.get("raw"), dict) else {}
    if task in {"单条审核", "文档审核", "批量审核", "多条审核"}:
        return "review_item", "单条/多条检测"
    if task in {"数据库扫描", "结构化审核"} or raw.get("tables"):
        return "data_table", "数据表"
    if task in {"规则解析", "规则入库", "知识库管理"}:
        return "knowledge", "知识库"
    image_suffixes = (".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", "图片", "image")
    if any(token in title for token in image_suffixes):
        return "image", "图片"
    resource_details = detail.get("resource_details") if isinstance(detail.get("resource_details"), list) else []
    if any(str(item.get("resource_type") or "").lower() == "image" for item in resource_details if isinstance(item, dict)):
        return "image", "图片"
    return "document", "文档"


def _workbench_detail_rows(row: Dict, limit: Optional[int] = 50) -> List[Dict]:
    detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
    raw = detail.get("raw") if isinstance(detail.get("raw"), dict) else {}
    downloads = [item for item in (detail.get("downloads") or []) if isinstance(item, dict) and item.get("url")]
    rows: List[Dict] = []
    task_name = str(row.get("task") or "")
    if task_name == "单条审核":
        raw_response = raw.get("response") if isinstance(raw.get("response"), dict) else {}
        direct_findings = raw_response.get("findings") if isinstance(raw_response.get("findings"), list) else detail.get("finding_samples") or []
    elif task_name == "文档审核":
        direct_findings = raw.get("findings") if isinstance(raw.get("findings"), list) else detail.get("finding_samples") or []
    else:
        direct_findings = []
    for finding in direct_findings:
        if not isinstance(finding, dict):
            continue
        entity = str(finding.get("entity_type") or "命中内容")
        value = str(finding.get("text_fragment") or "").strip()
        risk = finding.get("risk_level") or _finding_risk_level(entity) or row.get("risk") or "low"
        field_display = f"{_entity_label(entity)}：{value}" if value else _entity_label(entity)
        page_label = f"第 {finding.get('page')} 页" if finding.get("page") is not None else ""
        context_text = " / ".join(item for item in (page_label, value) if item) or row.get("summary") or ""
        rule_text = finding.get("reason") or detail.get("reason") or "敏感信息识别规则"
        matches = [{"text": value, "risk": risk, "entity": entity, "label": _entity_label(entity)}] if value else []
        rows.append(
            {
                "id": f"{row.get('id')}:finding:{len(rows)}",
                "asset_name": row.get("title") or row.get("task"),
                "hit_field": field_display,
                "hit_value": value,
                "sensitive_type": "敏感个人信息",
                "risk": risk,
                "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(str(risk), str(risk)),
                "rule": rule_text,
                "status": "待处理" if risk == "high" else "待复核",
                "recommendation": row.get("recommendation") or "人工复核后处置。",
                "context": context_text,
                "downloads": downloads,
                "sample": _sample_from_match(
                    asset=row.get("title") or row.get("task"),
                    field=field_display,
                    value=value,
                    risk=risk,
                    rule=rule_text,
                    context=context_text,
                    sensitive_type="敏感个人信息",
                    matches=matches,
                    source_text=context_text,
                ),
            }
        )
    batch_results = raw.get("results") if task_name in {"批量审核", "多条审核"} and isinstance(raw.get("results"), list) else []
    for result in batch_results:
        if not isinstance(result, dict):
            continue
        risk = result.get("risk_level") or "low"
        rows.append(
            {
                "id": f"{row.get('id')}:batch:{len(rows)}",
                "asset_name": result.get("doc_id") or row.get("title"),
                "hit_field": f"记录：{result.get('doc_id') or '-'}",
                "hit_value": result.get("masked_text") or "",
                "sensitive_type": "单条/多条检测",
                "risk": risk,
                "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(str(risk), str(risk)),
                "rule": f"命中 {result.get('finding_count', 0)} 项敏感信息",
                "status": "待处理" if risk == "high" else "待复核",
                "recommendation": row.get("recommendation") or "人工复核后处置。",
                "context": result.get("masked_text") or f"记录 {result.get('doc_id') or '-'}",
                "downloads": downloads,
                "sample": _sample_from_match(
                    asset=result.get("doc_id") or row.get("title"),
                    field="批量记录",
                    value=result.get("masked_text") or result.get("doc_id") or "",
                    risk=risk,
                    rule=f"命中 {result.get('finding_count', 0)} 项敏感信息",
                    context=result.get("masked_text") or "",
                    sensitive_type="单条/多条检测",
                ),
            }
        )
    for table in raw.get("tables") or []:
        if not isinstance(table, dict):
            continue
        for col in table.get("columns") or []:
            if not isinstance(col, dict):
                continue
            sample_hits = [hit for hit in (col.get("sample_hits") or []) if isinstance(hit, dict)]
            findings = sample_hits[0].get("findings") if sample_hits else []
            first_finding = findings[0] if isinstance(findings, list) and findings and isinstance(findings[0], dict) else {}
            risk = col.get("risk_level") or row.get("risk") or "low"
            if risk == "low" and not col.get("detected_entities") and not sample_hits:
                continue
            value_preview = sample_hits[0].get("value_preview") if sample_hits else ""
            rule_text = "、".join(col.get("detected_entities") or []) or "字段名敏感规则"
            context_text = first_finding.get("reason") or row.get("summary") or ""
            sample = _sample_from_match(
                asset=table.get("table_name") or row.get("title"),
                field=col.get("column_name") or "字段",
                value=value_preview,
                risk=risk,
                rule=rule_text,
                context=context_text,
                sensitive_type=col.get("asset_type") or "敏感个人信息",
            )
            rows.append(
                {
                    "id": f"{row.get('id')}:table:{len(rows)}",
                    "asset_name": table.get("table_name") or row.get("title"),
                    "hit_field": col.get("column_name") or "字段",
                    "hit_value": value_preview,
                    "sensitive_type": col.get("asset_type") or "字段",
                    "risk": risk,
                    "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(str(risk), str(risk)),
                    "rule": rule_text,
                    "status": "待处理" if risk == "high" else "待复核",
                    "recommendation": "脱敏/遮盖，必要时保留后四位并审批。" if risk == "high" else "人工复核业务必要性后放行。",
                    "context": context_text,
                    "downloads": downloads,
                    "sample": sample,
                }
            )
    for item in detail.get("resource_details") or []:
        if not isinstance(item, dict):
            continue
        samples = [sample for sample in (item.get("finding_samples") or []) if isinstance(sample, dict)]
        if samples:
            for sample_hit in samples[:10]:
                risk = sample_hit.get("risk_level") or item.get("risk_level") or row.get("risk") or "low"
                raw_value = sample_hit.get("text_fragment") or item.get("summary") or ""
                rule_text = sample_hit.get("reason") or "服务器资源规则"
                asset_name = item.get("resource_id") or row.get("title")
                context_text = _source_context_for_asset(asset_name, raw_value, item.get("summary") or raw_value)
                matches = _matches_from_context(context_text, sample_hit.get("entity_type") or "", raw_value, risk)
                field_display = _field_display_from_matches(matches, sample_hit.get("entity_type") or item.get("resource_type") or "资源", raw_value)
                value_display = "；".join(match.get("text", "") for match in matches if match.get("text")) or raw_value
                sample = _sample_from_match(
                    asset=asset_name,
                    field=field_display,
                    value=value_display,
                    risk=risk,
                    rule=rule_text,
                    context=context_text,
                    sensitive_type="敏感个人信息",
                    matches=matches,
                    source_text=context_text,
                )
                rows.append(
                    {
                        "id": f"{row.get('id')}:resource:{len(rows)}",
                        "asset_name": asset_name,
                        "hit_field": field_display,
                        "hit_value": value_display,
                        "sensitive_type": "敏感个人信息",
                        "risk": risk,
                        "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(str(risk), str(risk)),
                        "rule": rule_text,
                        "status": "待处理" if item.get("decision") == "block" or risk == "high" else "待复核",
                        "recommendation": "脱敏/遮盖后复核，必要时阻断外发。" if risk == "high" else "人工复核业务必要性。",
                        "context": context_text,
                        "downloads": downloads,
                        "sample": sample,
                    }
                )
            continue
        risk = item.get("risk_level") or row.get("risk") or "low"
        if risk == "low" and not item.get("finding_count"):
            continue
        rule_text = "；".join(item.get("reasons") or []) or item.get("summary") or "服务器资源规则"
        sample = _sample_from_match(
            asset=item.get("resource_id") or row.get("title"),
            field=item.get("resource_type") or "资源",
            value=item.get("summary") or "",
            risk=risk,
            rule=rule_text,
            context=item.get("summary") or "",
            sensitive_type="服务器资源",
        )
        rows.append(
            {
                "id": f"{row.get('id')}:resource:{len(rows)}",
                "asset_name": item.get("resource_id") or row.get("title"),
                "hit_field": item.get("resource_type") or item.get("source_kind") or "资源",
                "hit_value": item.get("summary") or "",
                "sensitive_type": item.get("source_kind") or "服务器资源",
                "risk": risk,
                "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(str(risk), str(risk)),
                "rule": rule_text,
                "status": "待处理" if item.get("decision") == "block" or risk == "high" else "待复核",
                "recommendation": "脱敏/遮盖后复核，必要时阻断外发。" if risk == "high" else "人工复核业务必要性。",
                "context": item.get("summary") or "",
                "downloads": downloads,
                "sample": sample,
            }
        )
    if not rows and row:
        risk = row.get("risk") or "low"
        rows.append(
            {
                "id": f"{row.get('id')}:summary",
                "asset_name": row.get("title") or row.get("task"),
                "hit_field": row.get("summary") or "任务结果",
                "hit_value": "",
                "sensitive_type": row.get("task") or "审查任务",
                "risk": risk,
                "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(str(risk), str(risk)),
                "rule": detail.get("reason") or row.get("recommendation") or "后端审查结果",
                "status": _workbench_status(row),
                "recommendation": row.get("recommendation") or "人工复核后处置。",
                "context": detail.get("report") or row.get("summary") or "",
                "downloads": downloads,
                "sample": _sample_from_match(
                    asset=row.get("title") or row.get("task"),
                    field="任务结果",
                    value=row.get("summary") or "",
                    risk=risk,
                    rule=detail.get("reason") or "后端审查结果",
                    context=row.get("recommendation") or "",
                    sensitive_type=row.get("task") or "审查任务",
                ),
            }
        )
    return rows if limit is None else rows[:limit]


def _enrich_workbench_task(row: Dict, reviewed_risks: Optional[Dict] = None, detail_limit: Optional[int] = 50) -> Dict:
    item = dict(row)
    asset_type, asset_label = _workbench_asset_type(row)
    detail_rows = _workbench_detail_rows(row, limit=detail_limit)
    detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
    downloads = [download for download in (detail.get("downloads") or []) if isinstance(download, dict) and download.get("url")]
    reviewed_risks = reviewed_risks or {}
    for detail_row in detail_rows:
        review = reviewed_risks.get(detail_row.get("id")) if isinstance(reviewed_risks, dict) else None
        if review:
            detail_row["reviewed"] = True
            detail_row["review"] = review
            detail_row["status"] = "已处理"
        else:
            detail_row["reviewed"] = False
    risk_counts = row.get("risk_counts") if isinstance(row.get("risk_counts"), dict) else {}
    hit_count = sum(int(risk_counts.get(level, 0) or 0) for level in ("high", "medium", "low"))
    item.update(
        {
            "asset_type": asset_type,
            "asset_type_label": asset_label,
            "display_status": _workbench_status(row),
            "hit_count": hit_count or len(detail_rows),
            "asset_count": len({detail.get("asset_name") for detail in detail_rows if detail.get("asset_name")}) or 1,
            "detail_rows": detail_rows,
            "downloads": downloads,
        }
    )
    return item


def _workbench_rules_payload() -> Dict:
    try:
        rules_payload = list_policy_knowledge_rules()
    except Exception:
        rules_payload = {"summary": {}, "rules": []}
    all_rules = [rule for rule in (rules_payload.get("rules") or []) if isinstance(rule, dict)]
    static_rules = [rule for rule in all_rules if rule.get("library") == "static" and not rule.get("deleted")]
    return {
        "summary": rules_payload.get("summary") if isinstance(rules_payload.get("summary"), dict) else {},
        "rules": static_rules,
        "all_rules": all_rules,
    }


def _workbench_risk_payload(rows: List[Dict]) -> List[Dict]:
    risks: List[Dict] = []
    for task in rows:
        for detail_row in task.get("detail_rows") or []:
            if detail_row.get("reviewed"):
                continue
            if detail_row.get("risk") not in {"high", "medium"}:
                continue
            risks.append(
                {
                    "id": detail_row.get("id"),
                    "task_id": task.get("id"),
                    "task_title": task.get("title") or task.get("task"),
                    "asset_name": detail_row.get("asset_name"),
                    "hit_field": detail_row.get("hit_field"),
                    "hit_value": detail_row.get("hit_value"),
                    "sensitive_type": detail_row.get("sensitive_type"),
                    "risk": detail_row.get("risk"),
                    "risk_label": detail_row.get("risk_label"),
                    "rule": detail_row.get("rule"),
                    "recommendation": detail_row.get("recommendation"),
                    "context": detail_row.get("context"),
                    "status": detail_row.get("status"),
                    "sample": detail_row.get("sample"),
                }
            )
    risk_rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(risks, key=lambda item: (risk_rank.get(item.get("risk"), 9), str(item.get("task_title") or "")))[:80]


def _workbench_report_payload(rows: List[Dict]) -> List[Dict]:
    reports: List[Dict] = []
    for task in rows:
        if task.get("display_status") != "审查完成":
            continue
        details = task.get("detail_rows") or []
        high = sum(1 for item in details if item.get("risk") == "high")
        medium = sum(1 for item in details if item.get("risk") == "medium")
        reports.append(
            {
                "id": task.get("id"),
                "title": task.get("title") or task.get("task"),
                "task": task.get("task"),
                "asset_type": task.get("asset_type"),
                "asset_type_label": task.get("asset_type_label"),
                "risk": task.get("risk"),
                "asset_count": task.get("asset_count", 0),
                "hit_count": task.get("hit_count", 0),
                "high_count": high,
                "medium_count": medium,
                "summary": task.get("summary") or "",
                "recommendation": task.get("recommendation") or "按命中明细完成脱敏、审批或人工复核。",
                "created_at": task.get("created_at"),
                "updated_at": task.get("updated_at"),
                "download_url": f"/api/asset-workbench/reports/{task.get('id')}/download",
            }
        )
    return reports[:60]


def _task_report_html(task: Dict) -> str:
    details = task.get("detail_rows") or []
    counts = {
        "high": sum(1 for item in details if item.get("risk") == "high"),
        "medium": sum(1 for item in details if item.get("risk") == "medium"),
        "low": sum(1 for item in details if item.get("risk") == "low"),
    }
    risk_labels = {"high": "高风险", "medium": "中风险", "low": "低风险"}
    detail_rows = "".join(
        f"""
        <tr>
          <td>{index}</td>
          <td>{html_escape(str(item.get("asset_name") or "-"))}</td>
          <td>{html_escape(str(item.get("hit_field") or item.get("hit_value") or "-"))}</td>
          <td>{html_escape(str(item.get("sensitive_type") or "-"))}</td>
          <td class="risk-{html_escape(str(item.get("risk") or "low"))}">{html_escape(risk_labels.get(item.get("risk"), str(item.get("risk") or "-")))}</td>
          <td>{html_escape(str(item.get("rule") or "-"))}</td>
          <td>{html_escape(str(item.get("context") or "-"))}</td>
          <td>{html_escape(str(item.get("status") or "-"))}</td>
        </tr>
        """
        for index, item in enumerate(details, start=1)
    )
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>{html_escape(str(task.get("title") or task.get("task") or "审查任务报告"))}</title>
  <style>
    body {{ margin: 0; padding: 32px; color: #1f2937; background: #f3f6fa; font: 14px/1.6 Arial, sans-serif; }}
    main {{ max-width: 1280px; margin: auto; padding: 28px; background: #fff; border: 1px solid #dbe4ef; }}
    h1 {{ margin: 0 0 8px; font-size: 26px; }} h2 {{ margin-top: 28px; font-size: 18px; }}
    .meta, .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0; }}
    .meta div, .metrics div {{ padding: 12px; border: 1px solid #e2e8f0; background: #f8fafc; }}
    strong, span {{ display: block; }} span {{ color: #64748b; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ padding: 9px; border: 1px solid #dbe4ef; text-align: left; vertical-align: top; overflow-wrap: anywhere; }}
    th {{ background: #eef4fb; }} .risk-high {{ color: #dc2626; font-weight: bold; }}
    .risk-medium {{ color: #b45309; font-weight: bold; }} .risk-low {{ color: #047857; font-weight: bold; }}
  </style>
</head>
<body><main>
  <h1>{html_escape(str(task.get("title") or task.get("task") or "审查任务报告"))}</h1>
  <p>{html_escape(str(task.get("summary") or "审查任务结果汇总"))}</p>
  <section class="meta">
    <div><span>任务类型</span><strong>{html_escape(str(task.get("task") or "-"))}</strong></div>
    <div><span>资产类型</span><strong>{html_escape(str(task.get("asset_type_label") or "-"))}</strong></div>
    <div><span>任务状态</span><strong>{html_escape(str(task.get("display_status") or "-"))}</strong></div>
    <div><span>总体风险</span><strong>{html_escape(risk_labels.get(task.get("risk"), str(task.get("risk") or "-")))}</strong></div>
  </section>
  <section class="metrics">
    <div><span>审查结果</span><strong>{len(details)}</strong></div>
    <div><span>高风险</span><strong>{counts["high"]}</strong></div>
    <div><span>中风险</span><strong>{counts["medium"]}</strong></div>
    <div><span>低风险</span><strong>{counts["low"]}</strong></div>
  </section>
  <h2>处理建议</h2><p>{html_escape(str(task.get("recommendation") or "按审查结果完成脱敏、审批或人工复核。"))}</p>
  <h2>全部审查结果</h2>
  <table>
    <thead><tr><th>序号</th><th>所属资产</th><th>命中字段</th><th>敏感类型</th><th>风险等级</th><th>命中规则</th><th>上下文</th><th>处理状态</th></tr></thead>
    <tbody>{detail_rows or '<tr><td colspan="8">暂无审查结果明细</td></tr>'}</tbody>
  </table>
</main></body></html>"""


def _history_hit_examples(rows: List[Dict]) -> List[Dict]:
    examples: List[Dict] = []
    for row in rows:
        for detail_row in row.get("detail_rows") or _workbench_detail_rows(row):
            sample = detail_row.get("sample") if isinstance(detail_row.get("sample"), dict) else {}
            if sample:
                examples.append(sample)
        detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
        raw = detail.get("raw") if isinstance(detail.get("raw"), dict) else {}
        for sample in detail.get("finding_samples") or []:
            if isinstance(sample, dict):
                examples.append(
                    {
                        "asset": sample.get("resource_id") or sample.get("source") or row.get("title"),
                        "field": sample.get("entity_type") or sample.get("column_name") or "命中内容",
                        "value": sample.get("text") or sample.get("value_preview") or sample.get("reason") or "",
                        "risk": sample.get("risk_level") or row.get("risk"),
                        "rule": sample.get("reason") or "敏感信息识别规则",
                        "context": "；".join(sample.get("basis") or []) if isinstance(sample.get("basis"), list) else sample.get("basis") or row.get("summary"),
                    }
                )
        for table in raw.get("tables") or []:
            for col in table.get("columns") or []:
                if col.get("risk_level") not in {"high", "medium"} and not col.get("detected_entities"):
                    continue
                sample_hits = col.get("sample_hits") or []
                value = sample_hits[0].get("value_preview") if sample_hits and isinstance(sample_hits[0], dict) else ""
                examples.append(
                    {
                        "asset": table.get("table_name") or row.get("title"),
                        "field": col.get("column_name") or "字段",
                        "value": value,
                        "risk": col.get("risk_level") or row.get("risk"),
                        "rule": "、".join(col.get("detected_entities") or []) or "字段名敏感规则",
                        "context": row.get("summary") or detail.get("reason") or "",
                    }
                )
    if examples:
        return examples[:8]
    return [
        {
            "asset": rows[0].get("title") if rows else "暂无任务",
            "field": "等待审查结果",
            "value": "新建任务后展示最新命中样例",
            "risk": rows[0].get("risk") if rows else "low",
            "rule": "后端检测结果",
            "context": rows[0].get("summary") if rows else "暂无历史扫描结果。",
        }
    ]


def _database_asset_payload() -> Dict:
    config = _default_mysql_asset_config()
    assets: List[Dict] = []
    stats = {"database_count": 0, "table_count": 0, "row_count": 0, "field_count": 0}
    connection = {"status": "unknown", "message": ""}
    try:
        test = test_connection(config)
        connection = {"status": "ok", "message": f"{test.get('host')}:{test.get('port')} / MySQL {test.get('version')}"}
        dbs = list_databases(config, include_system=False)
        stats["database_count"] = len(dbs)
        target_dbs = [config["database"]] if config.get("database") in dbs else dbs[:4]
        for db in target_dbs:
            tables = list_tables({**config, "database": db}, db)
            for table in tables:
                table_name = table.get("table_name") or ""
                columns: List[str] = []
                row_count = int(table.get("table_rows") or 0)
                try:
                    preview = preview_table({**config, "database": db}, db, table_name, limit=1)
                    columns = preview.get("columns") or []
                    row_count = int(preview.get("row_count") or row_count)
                except Exception:
                    columns = []
                stats["table_count"] += 1
                stats["row_count"] += row_count
                stats["field_count"] += len(columns)
                assets.append(
                    {
                        "id": f"{db}.{table_name}",
                        "name": table_name,
                        "database": db,
                        "type": "数据表",
                        "rows": row_count,
                        "fields": len(columns),
                        "columns": columns,
                        "comment": table.get("table_comment") or "",
                    }
                )
    except Exception as exc:
        connection = {"status": "error", "message": str(exc)}
    return {"config": {k: v for k, v in config.items() if k != "password"}, "connection": connection, "stats": stats, "assets": assets}


def _server_asset_payload(rows: List[Dict]) -> Dict:
    assets: List[Dict] = []
    for row in rows:
        detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
        for item in detail.get("resource_details") or []:
            if not isinstance(item, dict):
                continue
            assets.append(
                {
                    "id": item.get("resource_id"),
                    "name": Path(str(item.get("resource_id") or "")).name or item.get("resource_id"),
                    "type": item.get("resource_type") or item.get("source_kind") or "服务器资源",
                    "risk": item.get("risk_level"),
                    "decision": item.get("decision"),
                    "finding_count": item.get("finding_count", 0),
                    "summary": item.get("summary"),
                }
            )
    stats = {
        "resource_count": len(assets),
        "high_count": sum(1 for item in assets if item.get("risk") == "high"),
        "medium_count": sum(1 for item in assets if item.get("risk") == "medium"),
        "task_count": len(rows),
    }
    return {"stats": stats, "assets": assets[:80]}


@app.get("/api/asset-workbench")
def api_asset_workbench(mode: str = Query("database", pattern="^(database|server)$")):
    reviewed_risks = _load_reviewed_risks()
    rows = [_enrich_workbench_task(row, reviewed_risks) for row in _asset_history_rows(mode)]
    rules_payload = _workbench_rules_payload()
    risks = _workbench_risk_payload(rows)
    reports = _workbench_report_payload(rows)
    database_payload = _database_asset_payload()
    server_payload = _server_asset_payload(rows)
    asset_root = Path(os.getenv("PII_ASSET_SERVER_ROOT", str(ROOT)))
    file_inventory = _file_asset_inventory(asset_root)
    counts = {"high": 0, "medium": 0, "low": 0}
    status_counts = {"审查完成": 0, "审查中": 0, "待审查": 0}
    asset_type_stats = {
        "data_table": {"label": "数据表", "count": int(database_payload.get("stats", {}).get("table_count", 0) or 0)},
        "document": {"label": "文档", "count": int(file_inventory.get("counts", {}).get("document", 0) or 0)},
        "image": {"label": "图片", "count": int(file_inventory.get("counts", {}).get("image", 0) or 0)},
        "review_item": {"label": "单条/多条检测", "count": sum(1 for row in rows if row.get("asset_type") == "review_item")},
    }
    for row in rows:
        risk_counts = row.get("risk_counts") if isinstance(row.get("risk_counts"), dict) else {}
        for level in counts:
            try:
                counts[level] += int(risk_counts.get(level, 0) or 0)
            except (TypeError, ValueError):
                pass
        status_counts[row.get("display_status") or "待审查"] = status_counts.get(row.get("display_status") or "待审查", 0) + 1
    mode_payload = database_payload if mode == "database" else server_payload
    payload = {
        "mode": mode,
        "mode_label": "数据库检测" if mode == "database" else "服务器检测",
        "asset_types": asset_type_stats,
        "status_counts": status_counts,
        "nav_items": [
            {"id": "asset-center", "label": "资产中心", "count": sum(item["count"] for item in asset_type_stats.values())},
            {"id": "task-center", "label": "任务中心", "count": len(rows)},
            {"id": "review-rules", "label": "审查规则", "count": len(rules_payload["rules"])},
            {"id": "risk-disposal", "label": "风险处置", "count": len(risks)},
            {"id": "report-center", "label": "报告中心", "count": len(reports)},
            {"id": "system-admin", "label": "系统管理", "count": 0},
        ],
        "tasks": rows[:30],
        "latest_task": rows[0] if rows else None,
        "risk_counts": counts,
        "hit_examples": _history_hit_examples(rows),
        "rules": rules_payload["rules"],
        "rule_summary": rules_payload["summary"],
        "risks": risks,
        "reports": reports,
        "file_asset_root": str(asset_root),
        "file_assets": file_inventory.get("assets", {}),
        "assets_by_type": {
            "data_table": database_payload.get("assets", []),
            "document": file_inventory.get("assets", {}).get("document", []),
            "image": file_inventory.get("assets", {}).get("image", []),
            "review_item": [row for row in rows if row.get("asset_type") == "review_item"],
        },
    }
    payload.update(mode_payload)
    return payload


@app.get("/api/asset-workbench/reports/{task_id}/download")
def api_asset_workbench_download_report(task_id: str):
    row = next((item for item in list_history(limit=500).get("rows", []) if str(item.get("id")) == task_id), None)
    if not row:
        raise HTTPException(status_code=404, detail="Task report not found")
    task = _enrich_workbench_task(row, _load_reviewed_risks(), detail_limit=None)
    filename = f"{_safe_artifact_id(task_id, prefix='task_report')}_report.html"
    return HTMLResponse(
        content=_task_report_html(task),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/asset-workbench/risks/{risk_id}/review")
def api_asset_workbench_review_risk(risk_id: str, payload: Dict):
    if not risk_id:
        raise HTTPException(status_code=400, detail="risk_id required")
    reviewed_risks = _load_reviewed_risks()
    reviewed_risks[risk_id] = {
        "reviewed_at": datetime.now().isoformat(timespec="seconds"),
        "operator": payload.get("operator") or "web_user",
        "action": payload.get("action") or "人工审查",
        "note": payload.get("note") or "",
    }
    _save_reviewed_risks(reviewed_risks)
    return {"success": True, "risk_id": risk_id, "review": reviewed_risks[risk_id]}




def _risk_from_counts(high: int, medium: int) -> str:
    if high > 0:
        return "high"
    if medium > 0:
        return "medium"
    return "low"


def _append_mysql_scan_history(response: StructuredReviewResponse, task_name: str = "", dimensions: Optional[List[str]] = None, history_id: str = "") -> None:
    row_id = history_id or f"mysql_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    table = response.tables[0] if response.tables else None
    columns = list(table.columns) if table else []
    high_cols = sum(1 for col in columns if col.risk_level == "high")
    medium_cols = sum(1 for col in columns if col.risk_level == "medium")
    low_cols = sum(1 for col in columns if col.risk_level == "low")
    risk = response.overall_risk_level
    if risk == "high":
        report = "数据库表存在高风险字段，建议过滤高风险字段，导出前必须脱敏并审批。"
    elif risk == "medium":
        report = "数据库表存在中风险字段，建议复核字段用途并确认最小必要范围。"
    else:
        report = "数据库表未发现明显高风险字段，可放行并保留扫描记录。"
    reason = "；".join([
        f"{col.column_name} 命中 {', '.join(col.detected_entities) or '字段名规则'}，风险级别 {col.risk_level}"
        for col in columns
        if col.risk_level in {"high", "medium"} or col.detected_entities
    ]) or "未发现需过滤的高/中风险字段。"
    risk_counts = {"high": high_cols, "medium": medium_cols, "low": low_cols}
    score = score_from_risk_counts(risk_counts)
    rule_hit_counts = _structured_rule_counts(response)
    base_row = {
        "id": row_id,
        "task": "数据库扫描",
        "title": task_name.strip() or (table.table_name if table else response.source_name),
        "status": "评测完成",
        "risk": risk,
        "risk_counts": risk_counts,
        "score": score,
        "decision": response.decision,
        "summary": f"字段数 {len(columns)}，高/中/低 {high_cols}/{medium_cols}/{low_cols}",
        "recommendation": report,
        "detail": {
            "report": report,
            "reason": reason,
            "rule_hit_counts": rule_hit_counts,
            "visuals": {"dimension_hits": _mysql_dimension_hits(columns, dimensions)},
            "metrics": [
                {"label": "数据源", "value": response.source_name},
                {"label": "表名", "value": table.table_name if table else "-"},
                {"label": "字段数", "value": len(columns)},
                {"label": "高/中/低", "value": f"{high_cols}/{medium_cols}/{low_cols}"},
                {"label": "扫描维度", "value": ", ".join(dimensions or []) or "全部"},
            ],
            "items": [
                f"{col.column_name}：{col.risk_level} / {', '.join(col.detected_entities) or '-'}"
                for col in columns
            ],
        },
    }
    try:
        base_row["detail"]["raw"] = {**response.model_dump(), "requested_dimensions": dimensions or []}
    except Exception as exc:
        base_row["detail"]["raw_error"] = str(exc)[:500]
        base_row["detail"]["reason"] = f"{reason}；结构化明细序列化失败：{str(exc)[:200]}"
    upsert_history(base_row)


def _append_server_scan_history(response: ServerScanResponse, task_name: str = "", history_id: str = "") -> None:
    try:
        summary = response.summary
        risk = _risk_from_counts(summary.high_risk, summary.medium_risk)
        decision = "block" if summary.block_count > 0 else "review" if summary.review_count > 0 else "pass"
        if summary.high_risk > 0:
            report = "服务器扫描发现高风险资源，建议优先过滤或隔离高风险资源，输出前进行脱敏和审批。"
        elif summary.medium_risk > 0:
            report = "服务器扫描发现中风险资源，建议复核资源用途和业务必要性后放行。"
        else:
            report = "服务器扫描未发现高风险资源，可保留报告后放行。"
        reason = "；".join([
            f"{item.resource_id}：{'; '.join(item.reasons) if item.reasons else item.summary}"
            for item in response.resources[:20]
            if item.risk_level in {"high", "medium"} or item.reasons
        ]) or "未发现需过滤的高/中风险资源。"
        hit_risk_counts = {
            "high": sum((item.risk_counts or {}).get("high", 0) for item in response.resources),
            "medium": sum((item.risk_counts or {}).get("medium", 0) for item in response.resources),
            "low": sum((item.risk_counts or {}).get("low", 0) for item in response.resources),
        }
        score = score_from_risk_counts(hit_risk_counts)
        rule_hit_counts = _merge_rule_hit_counts([item.rule_hit_counts for item in response.resources])
        upsert_history(
            {
                "id": history_id or response.report_id,
                "task": "服务器扫描",
                "title": task_name.strip() or response.report_id,
                "status": "评测完成",
                "risk": risk,
                "risk_counts": hit_risk_counts,
                "score": score,
                "decision": decision,
                "summary": f"扫描资源 {summary.scanned_resources}，高/中/低 {summary.high_risk}/{summary.medium_risk}/{summary.low_risk}",
                "recommendation": report,
                "detail": {
                    "report": report,
                    "reason": reason,
                    "rule_hit_counts": rule_hit_counts,
                    "visuals": {"dimension_hits": _server_dimension_hits(response)},
                    "finding_samples": [sample for item in response.resources for sample in (item.finding_samples or [])][:10],
                    "resource_details": [item.model_dump() for item in response.resources[:50]],
                    "metrics": [
                        {"label": "报告ID", "value": response.report_id},
                        {"label": "根路径", "value": response.root_path or "-"},
                        {"label": "扫描资源", "value": summary.scanned_resources},
                        {"label": "高/中/低资源", "value": f"{summary.high_risk}/{summary.medium_risk}/{summary.low_risk}"},
                        {"label": "高/中/低字段命中", "value": f"{hit_risk_counts['high']}/{hit_risk_counts['medium']}/{hit_risk_counts['low']}"},
                        {"label": "错误数", "value": summary.error_count},
                        {"label": "扫描维度", "value": ", ".join(response.requested_dimensions or []) or "全部"},
                    ],
                    "items": [
                        f"{item.resource_type}：{item.risk_level} / {item.decision} / {item.resource_id}"
                        for item in response.resources[:50]
                    ],
                    "raw": response.model_dump(),
                },
            }
        )
    except Exception:
        pass


def _append_transfer_monitor_history(response: TransferMonitorResponse, task_name: str = "", history_id: str = "") -> None:
    try:
        summary = response.summary
        counts = {
            "high": summary.high_risk,
            "medium": summary.medium_risk,
            "low": summary.low_risk,
        }
        report = response.recommendation or _report_for_risk(
            response.overall_risk_level,
            "传输任务存在高风险资源，建议阻断传输或先完成脱敏审批。",
            "传输任务存在中风险资源，建议复核业务必要性后再放行。",
            "传输任务未发现明显高风险资源，可保留报告后放行。",
        )
        upsert_history(
            {
                "id": history_id or response.transfer_id,
                "task": "传输监控",
                "title": task_name.strip() or response.transfer_id,
                "status": "评测完成",
                "risk": response.overall_risk_level,
                "risk_counts": counts,
                "decision": response.overall_decision,
                "summary": f"传输项 {summary.scanned_items}，高/中/低 {summary.high_risk}/{summary.medium_risk}/{summary.low_risk}",
                "recommendation": report,
                "detail": {
                    "report": report,
                    "metrics": [
                        {"label": "传输ID", "value": response.transfer_id},
                        {"label": "源端", "value": response.source.name},
                        {"label": "目标端", "value": response.target.name},
                        {"label": "扫描项", "value": summary.scanned_items},
                        {"label": "高/中/低资源", "value": f"{summary.high_risk}/{summary.medium_risk}/{summary.low_risk}"},
                        {"label": "高/中/低字段命中", "value": f"{hit_risk_counts['high']}/{hit_risk_counts['medium']}/{hit_risk_counts['low']}"},
                    ],
                    "items": [
                        f"{item.item_id}：{item.risk_level} / {item.decision} / {item.summary}"
                        for item in response.items[:50]
                    ],
                    "raw": response.model_dump(),
                },
            }
        )
    except Exception:
        pass



def _dimension_entities(dimensions: Optional[List[str]]) -> Optional[List[str]]:
    if not dimensions:
        return None
    selected = []
    for raw in dimensions:
        selected.extend(DIMENSION_ENTITY_MAP.get(str(raw).strip().lower(), []))
    deduped = []
    for item in selected:
        if item not in deduped:
            deduped.append(item)
    return deduped or None

def _rule_counts(drafts: List[RuleDraft]) -> dict:
    return _risk_counts_from_levels([draft.risk_level for draft in drafts])


def _append_rule_analyze_history(response: RuleIngestAnalyzeResponse, history_id: str = "") -> None:
    counts = _rule_counts(response.drafts)
    risk = _risk_from_counts(counts["high"], counts["medium"])
    report = _report_for_risk(
        risk,
        "规则解析生成了高风险规则草案，确认入库前必须复核触发实体、适用场景和处置动作。",
        "规则解析生成了中风险规则草案，建议复核规则依据后再确认写入动态规则库。",
        "规则解析未生成高风险草案，可按需确认写入动态规则库。",
    )
    upsert_history(
        {
            "id": history_id or f"rule_analyze_{response.analysis_id}",
            "task": "规则解析",
            "title": response.analysis_id,
            "status": "评测完成",
            "risk": risk,
            "risk_counts": counts,
            "decision": "draft",
            "summary": f"生成 {response.rule_count} 条规则草案，解析器 {response.parser_used}",
            "recommendation": report,
            "detail": {
                "report": report,
                "metrics": [
                    {"label": "分析ID", "value": response.analysis_id},
                    {"label": "来源", "value": response.source_name},
                    {"label": "解析器", "value": response.parser_used},
                    {"label": "LLM", "value": "已使用" if response.llm_used else "未使用"},
                    {"label": "草案数量", "value": response.rule_count},
                ],
                "items": [
                    f"{draft.rule_id}：{draft.risk_level} / {draft.recommended_action} / {draft.title}"
                    for draft in response.drafts
                ],
                "raw": response.model_dump(),
            },
        }
    )


def _append_rule_approve_history(req: RuleIngestApproveRequest, response: RuleIngestApproveResponse) -> None:
    counts = _rule_counts(req.drafts)
    risk = _risk_from_counts(counts["high"], counts["medium"])
    report = "动态规则已由后端确认写入自定义规则库，可在知识库浏览中查看或删除。"
    upsert_history(
        {
            "id": f"rule_approve_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}",
            "task": "规则入库",
            "title": response.active_rules_file,
            "status": "评测完成",
            "risk": risk,
            "risk_counts": counts,
            "decision": "approved",
            "summary": f"已写入 {response.approved_count} 条动态规则",
            "recommendation": report,
            "detail": {
                "report": report,
                "metrics": [
                    {"label": "规则文件", "value": response.active_rules_file},
                    {"label": "写入数量", "value": response.approved_count},
                    {"label": "操作员", "value": req.operator or "-"},
                    {"label": "高/中/低", "value": f"{counts['high']}/{counts['medium']}/{counts['low']}"},
                ],
                "items": response.rule_ids,
                "raw": response.model_dump(),
            },
        }
    )


def _append_knowledge_action_history(action: str, title: str, response: RuleManagementActionResponse) -> None:
    report = f"知识库操作已完成：{action}。"
    message = response.message or report
    version_id = response.version_id or (response.version.version_id if response.version else "-")
    upsert_history(
        {
            "id": f"knowledge_{action}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}",
            "task": "知识库管理",
            "title": title,
            "status": "评测完成",
            "risk": "low",
            "risk_counts": {"high": 0, "medium": 0, "low": 1},
            "decision": action,
            "summary": message,
            "recommendation": report,
            "detail": {
                "report": report,
                "metrics": [
                    {"label": "操作", "value": action},
                    {"label": "目标", "value": title},
                    {"label": "版本", "value": version_id},
                ],
                "items": [message],
                "raw": response.model_dump(),
            },
        }
    )


@app.post("/api/db/mysql/scan", response_model=StructuredReviewResponse)
def api_mysql_scan(req: MySQLTableScanRequest):
    hid = req.history_id or f"mysql_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    mark_history_running(hid, "数据库扫描", req.task_name or f"{req.database}.{req.table}")
    try:
        table_payload = fetch_table_payload(req.model_dump(), database=req.database, table=req.table, limit=req.limit)
        response = scan_structured_tables(
            source_name=f"mysql://{req.host}:{req.port}/{req.database}/{req.table}",
            tables=[table_payload],
            use_llm=req.use_llm,
            scene=req.scene,
            allowed_entities=_dimension_entities(req.dimensions),
        )
        _append_mysql_scan_history(response, task_name=req.task_name or "", dimensions=req.dimensions, history_id=hid)
        return response
    except MySQLManagerError as exc:
        mark_history_failed(hid, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


@app.post("/api/server-scan/run", response_model=ServerScanResponse)
def api_server_scan_run(req: ServerScanRequest):
    hid = req.history_id or f"server_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    mark_history_running(hid, "服务器扫描", req.task_name or req.root_path or (req.remote_server.root_path if req.remote_server else "服务器扫描"))
    try:
        response = run_server_scan(req, output_dir=EXPORT_DIR)
        _append_server_scan_history(response, task_name=req.task_name or "", history_id=hid)
        return response
    except FileNotFoundError as exc:
        mark_history_failed(hid, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


@app.post("/api/transfer-monitor/run", response_model=TransferMonitorResponse)
def api_transfer_monitor_run(req: TransferMonitorRequest):
    hid = req.history_id or f"transfer_monitor_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    title = req.task_name or f"{req.source.name} -> {req.target.name}"
    mark_history_running(hid, "传输监控", title)
    try:
        response = run_transfer_monitor(req, output_dir=EXPORT_DIR)
        _append_transfer_monitor_history(response, task_name=req.task_name or "", history_id=hid)
        return response
    except FileNotFoundError as exc:
        mark_history_failed(hid, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


@app.get("/api/history")
def api_history(task: Optional[str] = None, limit: int = 200):
    return list_history(task=task, limit=limit)


@app.post("/api/history")
def api_history_append(payload: dict):
    return upsert_history(payload)


@app.delete("/api/history")
def api_history_clear():
    return clear_history()


@app.get("/api/knowledge/rules")
def api_knowledge_rules():
    return list_policy_knowledge_rules()


@app.post("/api/rule-ingest/analyze", response_model=RuleIngestAnalyzeResponse)
async def api_rule_ingest_analyze(
    file: Optional[UploadFile] = File(None),
    text: str = Form(""),
    source_name: str = Form("manual_text"),
    parser_mode: str = Form("auto"),
    history_id: str = Form(""),
    enable_ocr: bool = Form(False),
    ocr_engine: str = Form("paddleocr"),
):
    hid = history_id or f"rule_analyze_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    mark_history_running(hid, "规则解析", source_name.strip() or "规则解析")
    try:
        chunks: List[str] = []
        warnings: List[str] = []
        resolved_source = source_name.strip() or "manual_text"

        if file and file.filename:
            suffix = Path(file.filename).suffix.lower()
            doc_id = f"rule_source_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
            upload_path = UPLOAD_DIR / f"{doc_id}{suffix}"
            with upload_path.open("wb") as f:
                shutil.copyfileobj(file.file, f)
            resolved_source = file.filename
            try:
                pages, extract_warnings = extract_document_text(
                    str(upload_path),
                    enable_ocr=enable_ocr,
                    ocr_engine=ocr_engine,
                )
            except RuntimeError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            warnings.extend(extract_warnings)
            chunks.extend(str(page.get("text", "")) for page in pages)

        if text.strip():
            chunks.append(text.strip())

        merged_text = "\n".join(chunk for chunk in chunks if chunk.strip())
        if not merged_text.strip():
            raise HTTPException(status_code=400, detail="请上传规则文档，或输入规则文本。")

        response = analyze_rule_text(
            merged_text,
            source_name=resolved_source,
            output_dir=EXPORT_DIR,
            parser_mode=parser_mode,
        )
        response.warnings.extend(warnings)
        _append_rule_analyze_history(response, history_id=hid)
        return response
    except HTTPException as exc:
        mark_history_failed(hid, exc.detail)
        raise
    except Exception as exc:
        mark_history_failed(hid, str(exc))
        raise


@app.post("/api/rule-ingest/approve", response_model=RuleIngestApproveResponse)
def api_rule_ingest_approve(req: RuleIngestApproveRequest):
    if not req.drafts:
        raise HTTPException(status_code=400, detail="没有可确认的规则草案。")
    response = approve_rule_drafts([RuleDraft(**draft.model_dump()) for draft in req.drafts])
    _append_rule_approve_history(req, response)
    return response


@app.get("/api/rule-ingest/rules", response_model=RuleManagementListResponse)
def api_rule_ingest_rules():
    return list_custom_rules()


@app.post("/api/rule-ingest/rules/{rule_id}/status", response_model=RuleManagementActionResponse)
def api_rule_ingest_rule_status(rule_id: str, req: RuleStatusUpdateRequest):
    try:
        response = set_custom_rule_enabled(rule_id, enabled=req.enabled, operator=req.operator)
        _append_knowledge_action_history("启用" if req.enabled else "禁用", rule_id, response)
        return response
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.delete("/api/rule-ingest/rules/{rule_id}", response_model=RuleManagementActionResponse)
def api_rule_ingest_rule_delete(rule_id: str, req: RuleDeleteRequest):
    try:
        response = delete_custom_rule(rule_id, operator=req.operator)
        _append_knowledge_action_history("删除动态规则", rule_id, response)
        return response
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/rule-ingest/rollback", response_model=RuleManagementActionResponse)
def api_rule_ingest_rollback(req: RuleRollbackRequest):
    try:
        response = rollback_custom_rules(req.version_id, operator=req.operator)
        _append_knowledge_action_history("版本回滚", req.version_id, response)
        return response
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "result": None, "batch_result": None, "document_result": None})


@app.post("/web/review", response_class=HTMLResponse)
def web_review(
    request: Request,
    doc_id: str = Form(...),
    text: str = Form(...),
    strict_level: str = Form("medium"),
    action: str = Form("detect_and_mask"),
    detection_engine: str = Form("auto"),
):
    req = ReviewRequest(
        doc_id=doc_id,
        text=text,
        strict_level=strict_level,
        action=action,
        detection_engine=detection_engine,
        language="zh-CN",
    )
    resp = api_review(req)
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "result": resp.model_dump(),
            "input": req.model_dump(),
            "batch_result": None,
            "document_result": None,
        },
    )


@app.post("/web/review/batch", response_class=HTMLResponse)
async def web_review_batch(
    request: Request,
    file: UploadFile = File(...),
    strict_level: StrictLevel = Form(StrictLevel.medium),
    action: ActionType = Form(ActionType.detect_and_mask),
    detection_engine: DetectionEngine = Form(DetectionEngine.auto),
    entity_types: Optional[List[str]] = Form(None),
    task_name: str = Form(""),
):
    content = (await file.read()).decode("utf-8", errors="ignore")
    batch_resp = process_batch(
        filename=file.filename or "batch.txt",
        content=content,
        strict_level=strict_level,
        action=action,
        detection_engine=detection_engine,
        scene="web_batch",
        source_system="web_upload",
        operator="web_user",
        task_name=task_name,
        entity_types=entity_types,
    )
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "result": None,
            "batch_result": batch_resp.model_dump(),
            "batch_input": {
                "strict_level": strict_level.value,
                "action": action.value,
                "detection_engine": detection_engine.value,
                "filename": file.filename,
            },
            "document_result": None,
        },
    )


@app.post("/web/review/document", response_class=HTMLResponse)
async def web_review_document(
    request: Request,
    file: UploadFile = File(...),
    strict_level: StrictLevel = Form(StrictLevel.medium),
    detection_engine: DetectionEngine = Form(DetectionEngine.auto),
    action: ActionType = Form(ActionType.detect_and_mask),
    entity_types: Optional[List[str]] = Form(None),
    enable_ocr: bool = Form(True),
    ocr_engine: str = Form("paddleocr"),
    generate_redacted_file: bool = Form(True),
    task_name: str = Form(""),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename")

    suffix = Path(file.filename).suffix.lower()
    doc_id = f"doc_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    upload_path = UPLOAD_DIR / f"{doc_id}{suffix}"

    with upload_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    pages, warnings = extract_document_text(str(upload_path), enable_ocr=enable_ocr, ocr_engine=ocr_engine)
    result = _aggregate_document_review(
        doc_id=doc_id,
        pages=pages,
        strict_level=strict_level,
        action=action,
        detection_engine=detection_engine,
        entity_types=entity_types,
        source_system="web_document_upload",
        operator="web_user",
    )

    redacted_file = None
    redaction_stats = None
    if generate_redacted_file and result["findings_count"] > 0:
        if suffix == ".pdf":
            out_path = EXPORT_DIR / f"{doc_id}_redacted.pdf"
            page_bbox_map = build_bbox_map_from_findings(pages, result["findings"])
            if page_bbox_map:
                redaction_stats = redact_pdf_by_bboxes(str(upload_path), str(out_path), page_bbox_map)
                warnings.append("PDF redaction applied using OCR bounding boxes.")
            else:
                frag_map = {}
                for item in result["findings"]:
                    frag_map.setdefault(int(item["page"]), []).append(item["text_fragment"])
                redaction_stats = redact_pdf_by_fragments(str(upload_path), str(out_path), frag_map)
                warnings.append("PDF redaction applied using text fragment search.")
            redacted_file = f"/api/review/document/{doc_id}/download"
        elif suffix == ".docx":
            out_path = EXPORT_DIR / f"{doc_id}_redacted.docx"
            redaction_stats = redact_docx_text(
                str(upload_path),
                str(out_path),
                strict_level.value,
                detection_engine.value,
            )
            warnings.append("DOCX redaction applied using paragraph-level text masking.")
            redacted_file = f"/api/review/document/{doc_id}/download"
        elif suffix in IMAGE_SUFFIXES:
            out_path = EXPORT_DIR / f"{doc_id}_redacted{suffix}"
            page_bbox_map = build_bbox_map_from_findings(pages, result["findings"])
            image_bboxes = page_bbox_map.get(1, []) if page_bbox_map else []
            if image_bboxes:
                redaction_stats = redact_image_by_bboxes(str(upload_path), str(out_path), image_bboxes)
                warnings.append("Image redaction applied using OCR bounding boxes.")
                redacted_file = f"/api/review/document/{doc_id}/download"
            else:
                warnings.append("Image redaction skipped: OCR bounding boxes unavailable.")

    document_result = {
        "doc_id": doc_id,
        "file_name": file.filename,
        "task_name": task_name.strip() or file.filename,
        "file_type": suffix,
        "decision": result["decision"],
        "risk_level": result["risk_level"],
        "total_pages": result["total_pages"],
        "findings_count": result["findings_count"],
        "masked_preview": result["masked_preview"],
        "warnings": warnings,
        "redacted_file": redacted_file,
        "redaction_stats": redaction_stats,
        "per_page": result["per_page"],
    }
    _append_document_review_history(document_result)

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "result": None,
            "batch_result": None,
            "document_result": document_result,
            "document_input": {
                "strict_level": strict_level.value,
                "detection_engine": detection_engine.value,
                "action": action.value,
                "enable_ocr": enable_ocr,
                "ocr_engine": ocr_engine,
                "generate_redacted_file": generate_redacted_file,
                "filename": file.filename,
            },
        },
    )


@app.exception_handler(Exception)
async def all_exception_handler(_: Request, exc: Exception):
    return JSONResponse(status_code=500, content={"error": str(exc)})
