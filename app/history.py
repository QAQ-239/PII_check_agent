import json
import platform
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
HISTORY_PATH = ROOT / "outputs" / "history.jsonl"
_ENVIRONMENT_CACHE: Optional[Dict[str, str]] = None


def _read_rows() -> List[Dict]:
    rows: List[Dict] = []
    if not HISTORY_PATH.exists():
        return rows
    with HISTORY_PATH.open("r", encoding="utf-8") as f:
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


def _write_rows(rows: List[Dict]) -> None:
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    with HISTORY_PATH.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _read_first_line(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
    except Exception:
        return ""


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or platform.machine() or ""


def _memory_total() -> str:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                return f"{kb / 1024 / 1024:.1f} GiB"
    except Exception:
        pass
    return ""


def _gpu_info() -> str:
    try:
        result = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
            check=False,
            capture_output=True,
            text=True,
            timeout=2,
        )
        if result.returncode == 0:
            rows = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            if rows:
                return "; ".join(rows[:4])
    except Exception:
        pass
    return ""


def runtime_environment() -> Dict[str, str]:
    """Return actual backend runtime facts; no placeholder values."""
    global _ENVIRONMENT_CACHE
    if _ENVIRONMENT_CACHE is not None:
        return dict(_ENVIRONMENT_CACHE)
    disk = shutil.disk_usage(str(ROOT))
    env = {
        "操作系统": platform.platform(),
        "内核版本": platform.release(),
        "Python": platform.python_version(),
        "CPU": _cpu_model(),
        "内存": _memory_total(),
        "项目磁盘总量": f"{disk.total / 1024 / 1024 / 1024:.1f} GiB",
        "项目磁盘可用": f"{disk.free / 1024 / 1024 / 1024:.1f} GiB",
    }
    gpu = _gpu_info()
    if gpu:
        env["GPU"] = gpu
    hostname = _read_first_line(Path("/etc/hostname"))
    if hostname:
        env["主机名"] = hostname
    _ENVIRONMENT_CACHE = {key: value for key, value in env.items() if value}
    return dict(_ENVIRONMENT_CACHE)


def normalize_risk_counts(counts: Optional[Dict]) -> Optional[Dict[str, int]]:
    if not isinstance(counts, dict):
        return None
    normalized: Dict[str, int] = {}
    for level in ("high", "medium", "low"):
        try:
            normalized[level] = max(0, int(counts.get(level, 0) or 0))
        except (TypeError, ValueError):
            return None
    return normalized


def score_from_risk_counts(counts: Dict[str, int]) -> int:
    """Deterministic backend score derived from real high/medium/low counts."""
    normalized = normalize_risk_counts(counts) or {"high": 0, "medium": 0, "low": 0}
    total = normalized["high"] + normalized["medium"] + normalized["low"]
    if total <= 0:
        return 100
    penalty = (normalized["high"] * 40 + normalized["medium"] * 18) / total
    return max(0, min(100, int(round(100 - penalty))))


def _is_completed_history_payload(row: Dict) -> bool:
    decision = str(row.get("decision") or "")
    if decision in {"running", "failed"}:
        return False
    if decision:
        return True
    detail = row.get("detail")
    return "risk_counts" in row or "score" in row or (isinstance(detail, dict) and "raw" in detail)


def enrich_history_row(row: Dict, existing: Optional[Dict] = None, touch: bool = True) -> Dict:
    incoming = dict(row)
    base = dict(existing or {})
    base.update(incoming)
    base.setdefault("id", f"history_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}")
    base.setdefault("created_at", datetime.now().isoformat(timespec="seconds"))
    if touch:
        base["updated_at"] = datetime.now().isoformat(timespec="seconds")
    else:
        base.setdefault("updated_at", base.get("created_at") or datetime.now().isoformat(timespec="seconds"))
    # Final result writers intentionally omit status; when they upsert over a
    # running placeholder, force the visible state to completed instead of
    # inheriting the previous "评测中" value. Also repair old rows that have
    # completed result fields but still carry the stale running status.
    if "status" not in incoming:
        base["status"] = "评测完成" if _is_completed_history_payload(incoming) else base.get("status", "评测完成")
    elif incoming.get("status") == "评测中" and _is_completed_history_payload(incoming):
        base["status"] = "评测完成"
    base.setdefault("environment", runtime_environment())

    counts = normalize_risk_counts(base.get("risk_counts"))
    if counts is not None:
        base["risk_counts"] = counts
        base["score"] = score_from_risk_counts(counts)
        detail = base.get("detail")
        if isinstance(detail, dict):
            detail.setdefault("risk_counts", counts)
            detail.setdefault(
                "score_basis",
                "score = 100 - average(high*40 + medium*18 + low*0)，由后端基于真实风险数量计算。",
            )
    return base


def append_history(row: Dict) -> Dict:
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    item = enrich_history_row(row)
    with HISTORY_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return item


def upsert_history(row: Dict) -> Dict:
    incoming = dict(row)
    row_id = incoming.get("id")
    rows = _read_rows()
    existing_index = next((idx for idx, item in enumerate(rows) if row_id and item.get("id") == row_id), None)
    existing = rows[existing_index] if existing_index is not None else None
    item = enrich_history_row(incoming, existing=existing)
    if existing_index is None:
        rows.append(item)
    else:
        rows[existing_index] = item
    _write_rows(rows)
    return item


def mark_history_running(row_id: str, task: str, title: str, summary: str = "任务已提交，等待后端返回结果。") -> Dict:
    return upsert_history(
        {
            "id": row_id,
            "task": task,
            "title": title,
            "status": "评测中",
            "risk": "low",
            "decision": "running",
            "summary": summary,
            "recommendation": "评测中，等待后端输出最终建议。",
            "detail": {"reason": "任务已提交，后端正在执行。", "report": "评测中。"},
            "persist": False,
        }
    )


def mark_history_failed(row_id: str, error: str) -> Dict:
    reason = str(error or "后端任务失败")[:500]
    return upsert_history(
        {
            "id": row_id,
            "status": "评测失败",
            "risk": "high",
            "decision": "failed",
            "summary": reason,
            "recommendation": "任务执行失败，请根据过滤理由检查输入参数、连接信息或后端日志。",
            "detail": {"reason": reason, "report": "评测失败。"},
            "risk_counts": {"high": 1, "medium": 0, "low": 0},
        }
    )


def list_history(task: Optional[str] = None, limit: int = 200) -> Dict:
    raw_rows = _read_rows()
    rows = [enrich_history_row(row, existing=row, touch=False) for row in raw_rows]
    if rows != raw_rows:
        _write_rows(rows)
    if task:
        rows = [row for row in rows if str(row.get("task")) == task]
    rows = sorted(
        rows,
        key=lambda row: str(row.get("updated_at") or row.get("created_at", "")),
        reverse=True,
    )[: max(1, min(limit, 1000))]
    return {"history_file": str(HISTORY_PATH), "total": len(rows), "rows": rows}


def clear_history() -> Dict:
    if HISTORY_PATH.exists():
        HISTORY_PATH.unlink()
    return {"success": True, "history_file": str(HISTORY_PATH), "total": 0}
