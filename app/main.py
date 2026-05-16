import csv
import io
import json
import os
import re
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple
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
from app.history import append_history, clear_history, list_history
from app.detectors import detect
from app.service import mask_text, review_text
from app.structured_scan import scan_structured_content, scan_structured_tables


ROOT = Path(__file__).resolve().parent.parent
EXPORT_DIR = ROOT / "outputs"
UPLOAD_DIR = ROOT / "uploads"
VALID_JOB_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}
MEDIA_TYPES = {".pdf": "application/pdf", ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".bmp": "image/bmp", ".tif": "image/tiff", ".tiff": "image/tiff"}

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
    resp = build_review_response(req)
    save_log(req, resp)
    return resp


def _risk_rank(level: str) -> int:
    return {"low": 0, "medium": 1, "high": 2}.get(level, 0)


def _aggregate_document_review(
    doc_id: str,
    pages: List[dict],
    strict_level: StrictLevel,
    action: ActionType,
    detection_engine: DetectionEngine,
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


@app.post("/api/review/document")
async def api_review_document(
    file: UploadFile = File(...),
    strict_level: StrictLevel = Form(StrictLevel.medium),
    action: ActionType = Form(ActionType.detect_and_mask),
    detection_engine: DetectionEngine = Form(DetectionEngine.auto),
    generate_redacted_file: bool = Form(True),
    enable_ocr: bool = Form(True),
    ocr_engine: str = Form("paddleocr"),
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

    return {
        "doc_id": doc_id,
        "file_name": file.filename,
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


def process_batch(
    filename: str,
    content: str,
    strict_level: StrictLevel,
    action: ActionType,
    detection_engine: DetectionEngine,
    scene: str,
    source_system: str,
    operator: str,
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

    return BatchReviewResponse(
        job_id=job_id,
        total=len(results),
        high=risk_stat["high"],
        medium=risk_stat["medium"],
        low=risk_stat["low"],
        results=results,
        export_json=f"/api/review/batch/{job_id}/export?format=json",
        export_csv=f"/api/review/batch/{job_id}/export?format=csv",
    )


@app.post("/api/review/batch", response_model=BatchReviewResponse)
async def api_review_batch(
    file: UploadFile = File(...),
    strict_level: StrictLevel = Form(StrictLevel.medium),
    action: ActionType = Form(ActionType.detect_and_mask),
    detection_engine: DetectionEngine = Form(DetectionEngine.auto),
    scene: str = Form("general"),
    source_system: str = Form("batch_upload"),
    operator: str = Form("system"),
):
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
    )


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
):
    raw = await file.read()
    try:
        return scan_structured_content(
            source_name=file.filename or "structured.sql",
            raw_bytes=raw,
            use_llm=use_llm,
            scene=scene,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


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




def _risk_from_counts(high: int, medium: int) -> str:
    if high > 0:
        return "high"
    if medium > 0:
        return "medium"
    return "low"


def _append_mysql_scan_history(response: StructuredReviewResponse) -> None:
    try:
        table = response.tables[0] if response.tables else None
        high_cols = sum(1 for col in (table.columns if table else []) if col.risk_level == "high")
        medium_cols = sum(1 for col in (table.columns if table else []) if col.risk_level == "medium")
        low_cols = sum(1 for col in (table.columns if table else []) if col.risk_level == "low")
        risk = response.overall_risk_level
        if risk == "high":
            report = "数据库表存在高风险字段，建议过滤高风险字段，导出前必须脱敏并审批。"
        elif risk == "medium":
            report = "数据库表存在中风险字段，建议复核字段用途并确认最小必要范围。"
        else:
            report = "数据库表未发现明显高风险字段，可放行并保留扫描记录。"
        append_history(
            {
                "id": f"mysql_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}",
                "task": "数据库扫描",
                "title": table.table_name if table else response.source_name,
                "risk": risk,
                "decision": response.decision,
                "summary": f"字段数 {len(table.columns) if table else 0}，高/中/低 {high_cols}/{medium_cols}/{low_cols}",
                "recommendation": report,
                "detail": {
                    "report": report,
                    "metrics": [
                        {"label": "数据源", "value": response.source_name},
                        {"label": "表名", "value": table.table_name if table else "-"},
                        {"label": "字段数", "value": len(table.columns) if table else 0},
                        {"label": "高/中/低", "value": f"{high_cols}/{medium_cols}/{low_cols}"},
                    ],
                    "items": [
                        f"{col.column_name}：{col.risk_level} / {', '.join(col.detected_entities) or '-'}"
                        for col in (table.columns if table else [])
                    ],
                    "raw": response.model_dump(),
                },
            }
        )
    except Exception:
        pass


def _append_server_scan_history(response: ServerScanResponse) -> None:
    try:
        summary = response.summary
        risk = _risk_from_counts(summary.high_risk, summary.medium_risk)
        if summary.high_risk > 0:
            report = "服务器扫描发现高风险资源，建议优先过滤或隔离高风险资源，输出前进行脱敏和审批。"
        elif summary.medium_risk > 0:
            report = "服务器扫描发现中风险资源，建议复核资源用途和业务必要性后放行。"
        else:
            report = "服务器扫描未发现高风险资源，可保留报告后放行。"
        append_history(
            {
                "id": response.report_id,
                "task": "服务器扫描",
                "title": response.report_id,
                "risk": risk,
                "decision": "review" if risk in {"high", "medium"} else "pass",
                "summary": f"扫描资源 {summary.scanned_resources}，高/中/低 {summary.high_risk}/{summary.medium_risk}/{summary.low_risk}",
                "recommendation": report,
                "detail": {
                    "report": report,
                    "metrics": [
                        {"label": "报告ID", "value": response.report_id},
                        {"label": "根路径", "value": response.root_path or "-"},
                        {"label": "扫描资源", "value": summary.scanned_resources},
                        {"label": "高/中/低", "value": f"{summary.high_risk}/{summary.medium_risk}/{summary.low_risk}"},
                        {"label": "错误数", "value": summary.error_count},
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


@app.post("/api/db/mysql/scan", response_model=StructuredReviewResponse)
def api_mysql_scan(req: MySQLTableScanRequest):
    try:
        table_payload = fetch_table_payload(req.model_dump(), database=req.database, table=req.table, limit=req.limit)
        response = scan_structured_tables(
            source_name=f"mysql://{req.host}:{req.port}/{req.database}/{req.table}",
            tables=[table_payload],
            use_llm=req.use_llm,
            scene=req.scene,
        )
        _append_mysql_scan_history(response)
        return response
    except MySQLManagerError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/server-scan/run", response_model=ServerScanResponse)
def api_server_scan_run(req: ServerScanRequest):
    try:
        response = run_server_scan(req, output_dir=EXPORT_DIR)
        _append_server_scan_history(response)
        return response
    except FileNotFoundError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/transfer-monitor/run", response_model=TransferMonitorResponse)
def api_transfer_monitor_run(req: TransferMonitorRequest):
    try:
        return run_transfer_monitor(req, output_dir=EXPORT_DIR)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/history")
def api_history(task: Optional[str] = None, limit: int = 200):
    return list_history(task=task, limit=limit)


@app.post("/api/history")
def api_history_append(payload: dict):
    return append_history(payload)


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
    enable_ocr: bool = Form(False),
    ocr_engine: str = Form("paddleocr"),
):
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
    return response


@app.post("/api/rule-ingest/approve", response_model=RuleIngestApproveResponse)
def api_rule_ingest_approve(req: RuleIngestApproveRequest):
    if not req.drafts:
        raise HTTPException(status_code=400, detail="没有可确认的规则草案。")
    return approve_rule_drafts([RuleDraft(**draft.model_dump()) for draft in req.drafts])


@app.get("/api/rule-ingest/rules", response_model=RuleManagementListResponse)
def api_rule_ingest_rules():
    return list_custom_rules()


@app.post("/api/rule-ingest/rules/{rule_id}/status", response_model=RuleManagementActionResponse)
def api_rule_ingest_rule_status(rule_id: str, req: RuleStatusUpdateRequest):
    try:
        return set_custom_rule_enabled(rule_id, enabled=req.enabled, operator=req.operator)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.delete("/api/rule-ingest/rules/{rule_id}", response_model=RuleManagementActionResponse)
def api_rule_ingest_rule_delete(rule_id: str, req: RuleDeleteRequest):
    try:
        return delete_custom_rule(rule_id, operator=req.operator)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/rule-ingest/rollback", response_model=RuleManagementActionResponse)
def api_rule_ingest_rollback(req: RuleRollbackRequest):
    try:
        return rollback_custom_rules(req.version_id, operator=req.operator)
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
    enable_ocr: bool = Form(True),
    ocr_engine: str = Form("paddleocr"),
    generate_redacted_file: bool = Form(True),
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
