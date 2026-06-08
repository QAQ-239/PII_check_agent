import json
import os
import shlex
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Optional, Sequence, Tuple
from uuid import uuid4

from app.document_tools import extract_document_text
from app.models import (
    DetectionEngine,
    RemoteServerConfig,
    ServerScanError,
    ServerScanMySQLConfig,
    ServerScanRequest,
    ServerScanResourceResult,
    ServerScanResponse,
    ServerScanSummary,
    StrictLevel,
)
from app.mysql_manager import fetch_table_payload, list_databases, list_tables
from app.policy_engine import retrieve_policy_rules
from app.service import HIGH_SENS, LOW_SENS, MED_SENS, review_text
from app.structured_scan import scan_structured_content, scan_structured_tables

TEXT_SUFFIXES = {".txt", ".md", ".log"}
DOCUMENT_SUFFIXES = {".pdf", ".docx", ".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}
STRUCTURED_SUFFIXES = {".csv", ".json", ".xlsx", ".sql"}
SUPPORTED_SUFFIXES = TEXT_SUFFIXES | DOCUMENT_SUFFIXES | STRUCTURED_SUFFIXES
RISK_ORDER = {"low": 0, "medium": 1, "high": 2}
DIMENSION_ENTITY_MAP = {
    "identity": ["CN_ID", "NAME_HINT"],
    "contact": ["PHONE", "EMAIL", "ADDRESS_HINT"],
    "financial": ["BANK_CARD"],
    "credentials": ["PASSWORD_HINT"],
    "transaction": ["TRANSACTION"],
}
ALL_DIMENSIONS = tuple(DIMENSION_ENTITY_MAP.keys())



def _finding_risk_level(entity_type: str) -> str:
    if entity_type in HIGH_SENS:
        return "high"
    if entity_type in MED_SENS:
        return "medium"
    if entity_type in LOW_SENS:
        return "low"
    return "low"


def _risk_counts_from_findings(findings) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[_finding_risk_level(finding.entity_type)] += 1
    return counts


def _merge_risk_counts(left: dict, right: dict) -> dict:
    return {level: int(left.get(level, 0) or 0) + int(right.get(level, 0) or 0) for level in ("high", "medium", "low")}


def _policy_hits_for_findings(findings, scene: str, resource_name: str) -> List[dict]:
    entities = sorted({finding.entity_type for finding in findings})
    if not entities:
        return []
    return retrieve_policy_rules(
        scene=scene,
        table_name=resource_name,
        column_summaries=[{"column_name": resource_name, "detected_entities": entities}],
        top_k=8,
    )


def _rule_hit_counts(policy_hits: List[dict], hit_count: int) -> dict:
    if hit_count <= 0:
        return {}
    counts = {}
    for rule in policy_hits:
        basis = str(rule.get("basis") or rule.get("title") or rule.get("rule_id") or "未命名规则")
        counts[basis] = counts.get(basis, 0) + hit_count
    return counts


def _sample_findings(findings, policy_hits: Optional[List[dict]] = None, limit: int = 10) -> List[dict]:
    basis = [str(rule.get("basis") or rule.get("title") or rule.get("rule_id")) for rule in (policy_hits or []) if rule.get("basis") or rule.get("title") or rule.get("rule_id")]
    samples = []
    for finding in findings[:limit]:
        samples.append({
            "entity_type": finding.entity_type,
            "risk_level": _finding_risk_level(finding.entity_type),
            "text_fragment": finding.text_fragment,
            "reason": finding.reason,
            "basis": basis[:3],
        })
    return samples


def _format_policy_reasons(policy_hits: List[dict], findings, engine_used: str) -> List[str]:
    if not findings:
        return [f"未在所选维度下命中需过滤的敏感字段（检测引擎：{engine_used}）。"]
    reasons = []
    for rule in policy_hits[:5]:
        basis = str(rule.get("basis") or rule.get("title") or rule.get("rule_id"))
        title = str(rule.get("title") or "命中合规规则")
        action = str(rule.get("recommended_action") or "review")
        reasons.append(f"过滤依据：{basis}｜{title}｜建议动作：{action}")
    if reasons:
        return _dedupe(reasons)[:6]
    return _build_text_reasons(findings, engine_used)

def _max_risk(left: str, right: str) -> str:
    return left if RISK_ORDER.get(left, 0) >= RISK_ORDER.get(right, 0) else right


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    result: List[str] = []
    for item in items:
        value = str(item).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _count_sample_hits(response) -> int:
    return sum(len(column.sample_hits) for table in response.tables for column in table.columns)


def _resolve_dimensions(dimensions: Optional[Sequence[str]]) -> Tuple[List[str], Optional[List[str]]]:
    if not dimensions:
        selected = list(ALL_DIMENSIONS)
    else:
        selected = []
        for raw in dimensions:
            value = str(raw).strip().lower()
            if value in DIMENSION_ENTITY_MAP and value not in selected:
                selected.append(value)
        if not selected:
            selected = list(ALL_DIMENSIONS)

    allowed_entities = _dedupe([entity for name in selected for entity in DIMENSION_ENTITY_MAP[name]])
    return selected, allowed_entities or None


def _iter_files(root_path: Path, recursive: bool, max_files: int, exclude_dirs: Sequence[str], include_suffixes: Optional[Sequence[str]]) -> List[Path]:
    exclude_set = {item.strip() for item in exclude_dirs if item.strip()}
    allowed_suffixes = {suffix.lower() if suffix.startswith(".") else f".{suffix.lower()}" for suffix in include_suffixes or []}
    found: List[Path] = []
    iterator: Iterable[Path] = root_path.rglob("*") if recursive else root_path.glob("*")

    for path in iterator:
        relative_parts = path.relative_to(root_path).parts if path != root_path else ()
        if any(part in exclude_set for part in relative_parts):
            continue
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if allowed_suffixes:
            if suffix not in allowed_suffixes:
                continue
        elif suffix not in SUPPORTED_SUFFIXES:
            continue
        found.append(path)
        if len(found) >= max_files:
            break
    return sorted(found)


def _filter_remote_paths(paths: Sequence[str], root_path: str, max_files: int, exclude_dirs: Sequence[str], include_suffixes: Optional[Sequence[str]]) -> List[str]:
    exclude_set = {item.strip() for item in exclude_dirs if item.strip()}
    allowed_suffixes = {suffix.lower() if suffix.startswith(".") else f".{suffix.lower()}" for suffix in include_suffixes or []}
    root = PurePosixPath(root_path)
    found: List[str] = []

    for raw_path in sorted(paths):
        pure_path = PurePosixPath(raw_path)
        relative_parts = pure_path.relative_to(root).parts if pure_path != root else ()
        if any(part in exclude_set for part in relative_parts):
            continue
        suffix = pure_path.suffix.lower()
        if allowed_suffixes:
            if suffix not in allowed_suffixes:
                continue
        elif suffix not in SUPPORTED_SUFFIXES:
            continue
        found.append(raw_path)
        if len(found) >= max_files:
            break
    return found


def _build_text_reasons(findings, engine_used: str) -> List[str]:
    reasons = _dedupe([f"[{finding.entity_type}] {finding.reason}" for finding in findings])
    if reasons:
        return reasons[:5]
    return [f"No sensitive entities detected by {engine_used} under the selected dimensions."]


def _build_structured_reasons(response) -> List[str]:
    reasons: List[str] = []
    for table in response.tables[:3]:
        if table.llm_summary:
            reasons.append(str(table.llm_summary))
        if table.recommendation:
            reasons.append(str(table.recommendation))
        reasons.extend([f"规则依据：{basis}" for basis in table.compliance_basis[:3]])
        if not reasons:
            high_columns = [col.column_name for col in table.columns if col.risk_level == "high"]
            if high_columns:
                reasons.append(f"高风险列：{', '.join(high_columns[:5])}")
    return _dedupe(reasons)[:6] or ["No structured privacy risk basis was produced."]


def _scan_text_file(
    scan_path: Path,
    strict_level: StrictLevel,
    detection_engine: DetectionEngine,
    allowed_entities: Optional[List[str]] = None,
    resource_id: Optional[str] = None,
    source_kind: str = "file",
    metadata: Optional[dict] = None,
) -> ServerScanResourceResult:
    content = scan_path.read_text(encoding="utf-8", errors="ignore")
    findings, risk_level, decision, engine_used = review_text(
        text=content,
        strict_level=strict_level,
        entity_types=allowed_entities,
        detection_engine=detection_engine,
    )
    policy_hits = _policy_hits_for_findings(findings, scene="server_scan", resource_name=resource_id or str(scan_path))
    merged_metadata = dict(metadata or {})
    merged_metadata.update({"engine_used": engine_used, "size_bytes": scan_path.stat().st_size})
    return ServerScanResourceResult(
        resource_id=resource_id or str(scan_path),
        source_kind=source_kind,
        resource_type="text",
        decision=decision,
        risk_level=risk_level,
        finding_count=len(findings),
        summary=f"text file scanned with {engine_used}, findings={len(findings)}",
        reasons=_format_policy_reasons(policy_hits, findings, engine_used),
        risk_counts=_risk_counts_from_findings(findings),
        rule_hit_counts=_rule_hit_counts(policy_hits, len(findings)),
        finding_samples=_sample_findings(findings, policy_hits),
        metadata=merged_metadata,
    )


def _scan_document_file(
    scan_path: Path,
    strict_level: StrictLevel,
    detection_engine: DetectionEngine,
    enable_ocr: bool,
    ocr_engine: str,
    allowed_entities: Optional[List[str]] = None,
    resource_id: Optional[str] = None,
    source_kind: str = "file",
    metadata: Optional[dict] = None,
) -> ServerScanResourceResult:
    pages, warnings = extract_document_text(
        str(scan_path),
        enable_ocr=enable_ocr,
        ocr_engine=ocr_engine,
    )
    overall_risk = "low"
    decision = "pass"
    finding_count = 0
    page_hits = 0
    reasons: List[str] = []
    all_findings = []
    risk_counts = {"high": 0, "medium": 0, "low": 0}
    rule_hit_counts = {}
    samples = []
    engine_names = set()
    for page in pages:
        page_text = str(page.get("text") or "").strip()
        if not page_text:
            continue
        findings, risk_level, page_decision, engine_used = review_text(
            text=page_text,
            strict_level=strict_level,
            entity_types=allowed_entities,
            detection_engine=detection_engine,
        )
        if findings:
            page_hits += 1
            policy_hits = _policy_hits_for_findings(findings, scene="server_scan", resource_name=resource_id or str(scan_path))
            reasons.extend(_format_policy_reasons(policy_hits, findings, engine_used))
            page_samples = _sample_findings(findings, policy_hits, limit=10)
            for sample in page_samples:
                sample["page"] = page.get("page")
            samples.extend(page_samples)
            for basis, count in _rule_hit_counts(policy_hits, len(findings)).items():
                rule_hit_counts[basis] = rule_hit_counts.get(basis, 0) + count
        risk_counts = _merge_risk_counts(risk_counts, _risk_counts_from_findings(findings))
        all_findings.extend(findings)
        engine_names.add(engine_used)
        finding_count += len(findings)
        overall_risk = _max_risk(overall_risk, risk_level)
        if page_decision == "review":
            decision = "review"

    if not reasons:
        reasons.append("No sensitive entities detected in extracted document text under the selected dimensions.")

    merged_metadata = dict(metadata or {})
    merged_metadata.update({"page_count": len(pages), "size_bytes": scan_path.stat().st_size})
    return ServerScanResourceResult(
        resource_id=resource_id or str(scan_path),
        source_kind=source_kind,
        resource_type="document",
        decision=decision,
        risk_level=overall_risk,
        finding_count=finding_count,
        summary=f"document scanned across {len(pages)} page(s), pages_with_hits={page_hits}",
        reasons=_dedupe(reasons)[:6],
        warnings=warnings,
        risk_counts=risk_counts,
        rule_hit_counts=rule_hit_counts,
        finding_samples=samples[:10],
        metadata=merged_metadata,
    )


def _scan_structured_file(
    scan_path: Path,
    use_llm: bool,
    allowed_entities: Optional[List[str]] = None,
    resource_id: Optional[str] = None,
    source_kind: str = "file",
    scene: str = "server_scan",
    metadata: Optional[dict] = None,
) -> ServerScanResourceResult:
    response = scan_structured_content(
        source_name=scan_path.name,
        raw_bytes=scan_path.read_bytes(),
        use_llm=use_llm,
        scene=scene,
        allowed_entities=allowed_entities,
    )
    finding_count = _count_sample_hits(response)
    high_risk_tables = sum(1 for table in response.tables if table.overall_risk_level == "high")
    merged_metadata = dict(metadata or {})
    merged_metadata.update({"table_count": response.table_count, "statement_count": response.statement_count})
    rule_counts = {}
    samples = []
    for table in response.tables:
        for rule in table.policy_hits:
            basis = rule.basis or rule.title or rule.rule_id
            rule_counts[basis] = rule_counts.get(basis, 0) + max(1, sum(len(col.sample_hits) for col in table.columns))
        for col in table.columns:
            for hit in col.sample_hits[:3]:
                samples.append({
                    "entity_type": ",".join(col.detected_entities) or col.asset_type,
                    "risk_level": col.risk_level,
                    "text_fragment": hit.value_preview,
                    "reason": f"字段 {col.column_name} 命中 {col.asset_type}",
                    "basis": table.compliance_basis[:3],
                })
    return ServerScanResourceResult(
        resource_id=resource_id or str(scan_path),
        source_kind=source_kind,
        resource_type="structured",
        decision=response.decision,
        risk_level=response.overall_risk_level,
        finding_count=finding_count,
        summary=f"{response.table_count} table(s) scanned, high_risk_tables={high_risk_tables}",
        reasons=_build_structured_reasons(response),
        risk_counts={
            "high": sum(1 for table in response.tables for col in table.columns if col.risk_level == "high" for _ in col.sample_hits),
            "medium": sum(1 for table in response.tables for col in table.columns if col.risk_level == "medium" for _ in col.sample_hits),
            "low": sum(1 for table in response.tables for col in table.columns if col.risk_level == "low" for _ in col.sample_hits),
        },
        rule_hit_counts=rule_counts,
        finding_samples=samples[:10],
        metadata=merged_metadata,
    )


def _resolve_mysql_targets(config: ServerScanMySQLConfig) -> List[Tuple[str, str]]:
    payload = config.model_dump()
    limit_database = payload.get("database")
    targets = config.targets or []
    resolved: List[Tuple[str, str]] = []

    if targets:
        for target in targets:
            database = target.database
            if target.tables:
                for table in target.tables:
                    resolved.append((database, table))
                continue
            for item in list_tables(payload, database):
                resolved.append((database, str(item["table_name"])))
        return resolved

    databases = [limit_database] if limit_database else list_databases(payload, include_system=config.include_system)
    for database in databases:
        for item in list_tables(payload, database):
            resolved.append((database, str(item["table_name"])))
    return resolved


def _scan_mysql_tables(config: ServerScanMySQLConfig, allowed_entities: Optional[List[str]] = None, force_use_llm: bool = False) -> Tuple[List[ServerScanResourceResult], List[ServerScanError]]:
    results: List[ServerScanResourceResult] = []
    errors: List[ServerScanError] = []

    for database, table in _resolve_mysql_targets(config):
        resource_id = f"mysql://{config.host}:{config.port}/{database}/{table}"
        try:
            table_payload = fetch_table_payload(config.model_dump(), database=database, table=table, limit=config.limit_per_table)
            response = scan_structured_tables(
                source_name=resource_id,
                tables=[table_payload],
                use_llm=config.use_llm or force_use_llm,
                scene=config.scene,
                allowed_entities=allowed_entities,
            )
            finding_count = _count_sample_hits(response)
            rule_counts = {}
            samples = []
            for scanned_table in response.tables:
                table_hit_total = sum(len(col.sample_hits) for col in scanned_table.columns)
                for rule in scanned_table.policy_hits:
                    basis = rule.basis or rule.title or rule.rule_id
                    rule_counts[basis] = rule_counts.get(basis, 0) + max(1, table_hit_total)
                for col in scanned_table.columns:
                    for hit in col.sample_hits[:3]:
                        samples.append({
                            "entity_type": ",".join(col.detected_entities) or col.asset_type,
                            "risk_level": col.risk_level,
                            "text_fragment": hit.value_preview,
                            "reason": f"字段 {col.column_name} 命中 {col.asset_type}",
                            "basis": scanned_table.compliance_basis[:3],
                        })
            results.append(
                ServerScanResourceResult(
                    resource_id=resource_id,
                    source_kind="mysql",
                    resource_type="mysql_table",
                    decision=response.decision,
                    risk_level=response.overall_risk_level,
                    finding_count=finding_count,
                    summary=f"{response.table_count} table(s) scanned from MySQL",
                    reasons=_build_structured_reasons(response),
                    risk_counts={
                        "high": sum(1 for scanned_table in response.tables for col in scanned_table.columns if col.risk_level == "high" for _ in col.sample_hits),
                        "medium": sum(1 for scanned_table in response.tables for col in scanned_table.columns if col.risk_level == "medium" for _ in col.sample_hits),
                        "low": sum(1 for scanned_table in response.tables for col in scanned_table.columns if col.risk_level == "low" for _ in col.sample_hits),
                    },
                    rule_hit_counts=rule_counts,
                    finding_samples=samples[:10],
                    metadata={"database": database, "table": table, "table_count": response.table_count},
                )
            )
        except Exception as exc:
            errors.append(ServerScanError(resource_id=resource_id, source_kind="mysql", error=str(exc)))

    return results, errors


@contextmanager
def _ssh_env(password: str):
    with tempfile.TemporaryDirectory() as tmp_dir:
        askpass_path = Path(tmp_dir) / "askpass.sh"
        askpass_path.write_text("#!/bin/sh\nprintf '%s' \"$SSH_PASSWORD\"\n", encoding="utf-8")
        askpass_path.chmod(0o700)
        env = os.environ.copy()
        env.update(
            {
                "SSH_ASKPASS": str(askpass_path),
                "SSH_ASKPASS_REQUIRE": "force",
                "SSH_PASSWORD": password,
                "DISPLAY": env.get("DISPLAY") or ":9999",
            }
        )
        yield env


def _remote_target(config: RemoteServerConfig) -> str:
    return f"{config.username}@{config.host}"


def _base_ssh_args(config: RemoteServerConfig, command: str) -> List[str]:
    port_flag = "-P" if command in {"scp", "sftp"} else "-p"
    args = [command, port_flag, str(config.port), "-o", f"ConnectTimeout={config.connect_timeout}", "-o", "BatchMode=no"]
    if not config.strict_host_key_checking:
        args.extend(["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"])
    return args


def _run_remote_command(config: RemoteServerConfig, remote_command: str, text: bool = True) -> subprocess.CompletedProcess:
    args = ["setsid", "-w", *_base_ssh_args(config, "ssh"), _remote_target(config), remote_command]
    with _ssh_env(config.password) as env:
        proc = subprocess.run(args, capture_output=True, text=text, env=env, check=False)
    if proc.returncode != 0:
        message = proc.stderr if text else proc.stderr.decode("utf-8", errors="ignore")
        raise RuntimeError(message.strip() or f"remote command failed: {remote_command}")
    return proc


def _list_remote_files(config: RemoteServerConfig) -> List[str]:
    remote_command = f"find {shlex.quote(config.root_path)} -type f -print0"
    proc = _run_remote_command(config, remote_command, text=False)
    stdout = proc.stdout.decode("utf-8", errors="ignore")
    return [item for item in stdout.split("\0") if item]


def _quote_remote_spec(path: str) -> str:
    return "'" + path.replace("'", "'\"'\"'") + "'"


def _download_remote_file(config: RemoteServerConfig, remote_path: str, local_path: Path) -> None:
    remote_spec = f"{_remote_target(config)}:{_quote_remote_spec(remote_path)}"
    args = ["setsid", "-w", *_base_ssh_args(config, "scp"), remote_spec, str(local_path)]
    with _ssh_env(config.password) as env:
        proc = subprocess.run(args, capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"failed to download remote file: {remote_path}")


def _scan_remote_files(req: ServerScanRequest, allowed_entities: Optional[List[str]] = None) -> Tuple[List[ServerScanResourceResult], List[ServerScanError]]:
    config = req.remote_server
    if config is None:
        return [], []

    results: List[ServerScanResourceResult] = []
    errors: List[ServerScanError] = []
    listed_paths = _list_remote_files(config)
    selected_paths = _filter_remote_paths(
        listed_paths,
        root_path=config.root_path,
        max_files=req.max_files,
        exclude_dirs=req.exclude_dirs,
        include_suffixes=req.include_suffixes,
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        for remote_path in selected_paths:
            resource_id = f"ssh://{config.username}@{config.host}:{config.port}{remote_path}"
            try:
                suffix = PurePosixPath(remote_path).suffix.lower()
                local_path = tmp_root / f"{uuid4().hex}{suffix}"
                _download_remote_file(config, remote_path, local_path)
                metadata = {"remote_host": config.host, "remote_port": config.port, "remote_path": remote_path}
                if suffix in TEXT_SUFFIXES:
                    result = _scan_text_file(
                        local_path,
                        strict_level=req.strict_level,
                        detection_engine=req.detection_engine,
                        allowed_entities=allowed_entities,
                        resource_id=resource_id,
                        source_kind="remote_file",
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
                        source_kind="remote_file",
                        metadata=metadata,
                    )
                else:
                    result = _scan_structured_file(
                        local_path,
                        use_llm=req.structured_use_llm,
                        allowed_entities=allowed_entities,
                        resource_id=resource_id,
                        source_kind="remote_file",
                        scene="remote_server_scan",
                        metadata=metadata,
                    )
                results.append(result)
            except Exception as exc:
                errors.append(ServerScanError(resource_id=resource_id, source_kind="remote_server", error=str(exc)))

    return results, errors


def run_server_scan(req: ServerScanRequest, output_dir: Path) -> ServerScanResponse:
    resources: List[ServerScanResourceResult] = []
    errors: List[ServerScanError] = []
    root_path = Path(req.root_path).resolve() if req.root_path else None
    requested_dimensions, allowed_entities = _resolve_dimensions(req.dimensions)
    effective_structured_use_llm = req.structured_use_llm or req.detection_engine == DetectionEngine.llm

    if root_path:
        if not root_path.exists() or not root_path.is_dir():
            raise FileNotFoundError(f"root_path does not exist or is not a directory: {root_path}")

        for path in _iter_files(
            root_path=root_path,
            recursive=req.recursive,
            max_files=req.max_files,
            exclude_dirs=req.exclude_dirs,
            include_suffixes=req.include_suffixes,
        ):
            try:
                suffix = path.suffix.lower()
                if suffix in TEXT_SUFFIXES:
                    result = _scan_text_file(
                        path,
                        strict_level=req.strict_level,
                        detection_engine=req.detection_engine,
                        allowed_entities=allowed_entities,
                    )
                elif suffix in DOCUMENT_SUFFIXES:
                    result = _scan_document_file(
                        path,
                        strict_level=req.strict_level,
                        detection_engine=req.detection_engine,
                        enable_ocr=req.enable_ocr,
                        ocr_engine=req.ocr_engine,
                        allowed_entities=allowed_entities,
                    )
                else:
                    result = _scan_structured_file(
                        path,
                        use_llm=effective_structured_use_llm,
                        allowed_entities=allowed_entities,
                    )
                resources.append(result)
            except Exception as exc:
                errors.append(ServerScanError(resource_id=str(path), source_kind="file", error=str(exc)))

    if req.remote_server:
        if req.detection_engine == DetectionEngine.llm and not req.structured_use_llm:
            req.structured_use_llm = True
        remote_results, remote_errors = _scan_remote_files(req, allowed_entities=allowed_entities)
        resources.extend(remote_results)
        errors.extend(remote_errors)

    if req.mysql:
        mysql_results, mysql_errors = _scan_mysql_tables(req.mysql, allowed_entities=allowed_entities, force_use_llm=effective_structured_use_llm)
        resources.extend(mysql_results)
        errors.extend(mysql_errors)

    high_risk = sum(1 for item in resources if item.risk_level == "high")
    medium_risk = sum(1 for item in resources if item.risk_level == "medium")
    low_risk = sum(1 for item in resources if item.risk_level == "low")
    review_count = sum(1 for item in resources if item.decision == "review")
    block_count = sum(1 for item in resources if item.decision == "block")
    pass_count = sum(1 for item in resources if item.decision in {"pass", "allow"})
    report_id = f"server_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"

    response = ServerScanResponse(
        report_id=report_id,
        generated_at=datetime.now().isoformat(timespec="seconds"),
        root_path=str(root_path) if root_path else (req.remote_server.root_path if req.remote_server else None),
        requested_dimensions=requested_dimensions,
        report_file=None,
        summary=ServerScanSummary(
            total_resources=len(resources) + len(errors),
            scanned_resources=len(resources),
            high_risk=high_risk,
            medium_risk=medium_risk,
            low_risk=low_risk,
            block_count=block_count,
            review_count=review_count,
            pass_count=pass_count,
            error_count=len(errors),
        ),
        resources=resources,
        errors=errors,
    )

    if req.write_report:
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / f"{report_id}.json"
        report_path.write_text(json.dumps(response.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")
        response.report_file = str(report_path)

    return response
