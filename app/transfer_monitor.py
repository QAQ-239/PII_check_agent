import json
import tempfile
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import List, Optional
from uuid import uuid4

from app.models import (
    ServerScanError,
    TransferItemRequest,
    TransferItemResult,
    TransferMonitorRequest,
    TransferMonitorResponse,
    TransferMonitorSummary,
)
from app.server_scan import (
    DOCUMENT_SUFFIXES,
    STRUCTURED_SUFFIXES,
    TEXT_SUFFIXES,
    _dedupe,
    _download_remote_file,
    _max_risk,
    _resolve_dimensions,
    _scan_document_file,
    _scan_structured_file,
    _scan_text_file,
)


def _validation_guide() -> List[str]:
    return [
        "准备一份包含身份证号、手机号或银行卡号的测试文件，分别模拟从服务器 A 传到服务器 B。",
        "调用 /api/transfer-monitor/run，确认 item 结果包含 risk_level、decision、monitoring_action 和 reasons。",
        "再准备一份低风险普通文件，确认 overall_decision 会降低到 allow 或 review。",
        "将 dimensions 缩小为特定维度（如 contact），确认仅该维度相关实体会触发告警。",
        "若启用远程服务器场景，先验证 SSH 凭据可访问目标文件，再比对本地/远程结果是否一致。",
    ]


def _normalize_item_id(item: TransferItemRequest, index: int) -> str:
    return item.item_id or f"item_{index:03d}"


def _monitoring_action_for_risk(risk_level: str) -> str:
    if risk_level == "high":
        return "block_transfer"
    if risk_level == "medium":
        return "review_transfer"
    return "allow_transfer"


def _overall_decision_for_risk(risk_level: str) -> str:
    if risk_level == "high":
        return "block"
    if risk_level == "medium":
        return "review"
    return "allow"


def _transfer_recommendation(overall_risk: str, cross_server: bool, target_name: str) -> str:
    if overall_risk == "high":
        if cross_server:
            return f"检测到高风险内容跨服务器传输到 {target_name}，建议阻断并先做脱敏、最小化和审批。"
        return "检测到高风险内容传输，建议阻断并先做脱敏、最小化和审批。"
    if overall_risk == "medium":
        return "检测到中风险内容传输，建议人工复核并确认接收范围后再放行。"
    return "未检测到高风险传输内容，可放行并保留审计记录。"


def _transfer_reasons(item_results: List[TransferItemResult], overall_risk: str, source_name: str, target_name: str, cross_server: bool) -> List[str]:
    reasons: List[str] = []
    if cross_server:
        reasons.append(f"检测场景为 {source_name} 到 {target_name} 的跨服务器传输，传输链路会扩大敏感数据暴露面。")
    if overall_risk == "high":
        reasons.append("存在高风险传输项，建议阻断传输并先进行脱敏、最小化和审批。")
    elif overall_risk == "medium":
        reasons.append("存在中风险传输项，建议人工复核接收范围和业务必要性。")
    else:
        reasons.append("当前传输项未检测到高风险敏感内容，可结合审计记录放行。")

    for item in item_results[:3]:
        if item.reasons:
            reasons.append(f"{item.item_id}: {item.reasons[0]}")
    return _dedupe(reasons)[:6]


def _is_cross_server(source, target) -> bool:
    source_host = source.host or source.name
    target_host = target.host or target.name
    return source_host != target_host


def _scan_local_transfer_item(req: TransferMonitorRequest, item: TransferItemRequest, allowed_entities: Optional[List[str]], item_id: str) -> TransferItemResult:
    local_path = Path(str(item.local_path)).resolve()
    if not local_path.exists() or not local_path.is_file():
        raise FileNotFoundError(f"local_path does not exist or is not a file: {local_path}")

    suffix = local_path.suffix.lower()
    metadata = {"source_mode": "local_file"}
    if suffix in TEXT_SUFFIXES:
        result = _scan_text_file(
            local_path,
            strict_level=req.strict_level,
            detection_engine=req.detection_engine,
            allowed_entities=allowed_entities,
            resource_id=str(local_path),
            source_kind="transfer_local_file",
            metadata=metadata,
        )
    elif suffix in DOCUMENT_SUFFIXES:
        result = _scan_document_file(
            local_path,
            strict_level=req.strict_level,
            detection_engine=req.detection_engine,
            enable_ocr=req.enable_ocr,
            ocr_engine=req.ocr_engine,
            allowed_entities=allowed_entities,
            resource_id=str(local_path),
            source_kind="transfer_local_file",
            metadata=metadata,
        )
    elif suffix in STRUCTURED_SUFFIXES:
        result = _scan_structured_file(
            local_path,
            use_llm=req.structured_use_llm or req.detection_engine.value == "llm",
            allowed_entities=allowed_entities,
            resource_id=str(local_path),
            source_kind="transfer_local_file",
            scene="transfer_monitor",
            metadata=metadata,
        )
    else:
        raise RuntimeError(f"Unsupported transfer item suffix: {suffix}")

    return TransferItemResult(
        item_id=item_id,
        label=item.label or local_path.name,
        source_resource_id=result.resource_id,
        decision=result.decision,
        risk_level=result.risk_level,
        monitoring_action=_monitoring_action_for_risk(result.risk_level),
        finding_count=result.finding_count,
        summary=result.summary,
        reasons=result.reasons,
        metadata=result.metadata,
    )


def _scan_remote_transfer_item(req: TransferMonitorRequest, item: TransferItemRequest, allowed_entities: Optional[List[str]], item_id: str) -> TransferItemResult:
    if item.remote_server is None:
        raise RuntimeError("remote_server is required for remote transfer item")

    remote_path = item.remote_path or item.remote_server.root_path
    suffix = PurePosixPath(remote_path).suffix.lower()
    with tempfile.TemporaryDirectory() as tmp_dir:
        local_path = Path(tmp_dir) / f"{uuid4().hex}{suffix}"
        _download_remote_file(item.remote_server, remote_path, local_path)
        metadata = {
            "source_mode": "remote_file",
            "remote_host": item.remote_server.host,
            "remote_port": item.remote_server.port,
            "remote_path": remote_path,
        }
        resource_id = f"ssh://{item.remote_server.username}@{item.remote_server.host}:{item.remote_server.port}{remote_path}"
        if suffix in TEXT_SUFFIXES:
            result = _scan_text_file(
                local_path,
                strict_level=req.strict_level,
                detection_engine=req.detection_engine,
                allowed_entities=allowed_entities,
                resource_id=resource_id,
                source_kind="transfer_remote_file",
                metadata=metadata,
            )
        elif suffix in DOCUMENT_SUFFIXES:
            result = _scan_document_file(
                local_path,
                strict_level=req.strict_level,
                detection_engine=req.detection_engine,
                enable_ocr=req.enable_ocr,
                ocr_engine=req.ocr_engine,
                allowed_entities=allowed_entities,
                resource_id=resource_id,
                source_kind="transfer_remote_file",
                metadata=metadata,
            )
        elif suffix in STRUCTURED_SUFFIXES:
            result = _scan_structured_file(
                local_path,
                use_llm=req.structured_use_llm or req.detection_engine.value == "llm",
                allowed_entities=allowed_entities,
                resource_id=resource_id,
                source_kind="transfer_remote_file",
                scene="transfer_monitor",
                metadata=metadata,
            )
        else:
            raise RuntimeError(f"Unsupported transfer item suffix: {suffix}")

    return TransferItemResult(
        item_id=item_id,
        label=item.label or PurePosixPath(remote_path).name,
        source_resource_id=result.resource_id,
        decision=result.decision,
        risk_level=result.risk_level,
        monitoring_action=_monitoring_action_for_risk(result.risk_level),
        finding_count=result.finding_count,
        summary=result.summary,
        reasons=result.reasons,
        metadata=result.metadata,
    )


def run_transfer_monitor(req: TransferMonitorRequest, output_dir: Path) -> TransferMonitorResponse:
    requested_dimensions, allowed_entities = _resolve_dimensions(req.dimensions)
    item_results: List[TransferItemResult] = []
    errors: List[ServerScanError] = []
    overall_risk = "low"
    cross_server = _is_cross_server(req.source, req.target)

    for index, item in enumerate(req.items, start=1):
        item_id = _normalize_item_id(item, index)
        try:
            if item.local_path:
                result = _scan_local_transfer_item(req, item, allowed_entities, item_id)
            elif item.remote_server:
                result = _scan_remote_transfer_item(req, item, allowed_entities, item_id)
            else:
                raise RuntimeError("Transfer item must include local_path or remote_server")

            if cross_server and result.risk_level in {"medium", "high"}:
                result.reasons = _dedupe(
                    [
                        f"该资源将从 {req.source.name} 传输到 {req.target.name}，跨服务器传输会扩大暴露面。",
                        *result.reasons,
                    ]
                )
            item_results.append(result)
            overall_risk = _max_risk(overall_risk, result.risk_level)
        except Exception as exc:
            errors.append(ServerScanError(resource_id=item_id, source_kind="transfer_item", error=str(exc)))

    block_count = sum(1 for item in item_results if item.monitoring_action == "block_transfer")
    review_count = sum(1 for item in item_results if item.monitoring_action == "review_transfer")
    allow_count = sum(1 for item in item_results if item.monitoring_action == "allow_transfer")
    summary = TransferMonitorSummary(
        total_items=len(req.items),
        scanned_items=len(item_results),
        high_risk=sum(1 for item in item_results if item.risk_level == "high"),
        medium_risk=sum(1 for item in item_results if item.risk_level == "medium"),
        low_risk=sum(1 for item in item_results if item.risk_level == "low"),
        block_count=block_count,
        review_count=review_count,
        allow_count=allow_count,
        error_count=len(errors),
    )

    response = TransferMonitorResponse(
        transfer_id=f"transfer_monitor_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}",
        generated_at=datetime.now().isoformat(timespec="seconds"),
        source=req.source,
        target=req.target,
        requested_dimensions=requested_dimensions,
        overall_risk_level=overall_risk,
        overall_decision=_overall_decision_for_risk(overall_risk),
        recommendation=_transfer_recommendation(overall_risk, cross_server=cross_server, target_name=req.target.name),
        reasons=_transfer_reasons(
            item_results,
            overall_risk=overall_risk,
            source_name=req.source.name,
            target_name=req.target.name,
            cross_server=cross_server,
        ),
        validation_guide=_validation_guide(),
        summary=summary,
        items=item_results,
        errors=errors,
    )

    if req.write_report:
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / f"{response.transfer_id}.json"
        response.report_file = str(report_path)
        report_path.write_text(json.dumps(response.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")

    return response
