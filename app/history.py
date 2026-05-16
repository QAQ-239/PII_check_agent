import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
HISTORY_PATH = ROOT / "outputs" / "history.jsonl"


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


def append_history(row: Dict) -> Dict:
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    item = dict(row)
    item.setdefault("id", f"history_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}")
    item.setdefault("created_at", datetime.now().isoformat(timespec="seconds"))
    with HISTORY_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return item


def list_history(task: Optional[str] = None, limit: int = 200) -> Dict:
    rows = _read_rows()
    if task:
        rows = [row for row in rows if str(row.get("task")) == task]
    rows = sorted(rows, key=lambda row: str(row.get("created_at", "")), reverse=True)[: max(1, min(limit, 1000))]
    return {"history_file": str(HISTORY_PATH), "total": len(rows), "rows": rows}


def clear_history() -> Dict:
    if HISTORY_PATH.exists():
        HISTORY_PATH.unlink()
    return {"success": True, "history_file": str(HISTORY_PATH), "total": 0}
