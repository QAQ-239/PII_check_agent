import csv
import io
import json
import re
from pathlib import Path
from typing import Dict, List

import pandas as pd

from app.detectors import detect
from app.llm_adapter import structured_compliance_review
from app.policy_engine import retrieve_policy_rules, summarize_policy_hits
from app.models import StructuredColumnResult, StructuredReviewResponse, StructuredSampleHit, StructuredTableResult

INSERT_RE = re.compile(
    r"INSERT\s+INTO\s+([`\w.]+)\s*\((.*?)\)\s*VALUES\s*(.*?);",
    re.IGNORECASE | re.DOTALL,
)

COLUMN_SIGNAL_MAP = {
    "姓名": ["NAME_HINT"],
    "名称": ["NAME_HINT"],
    "客户": ["NAME_HINT"],
    "name": ["NAME_HINT"],
    "full_name": ["NAME_HINT"],
    "customer_name": ["NAME_HINT"],
    "身份证": ["CN_ID"],
    "证件": ["CN_ID"],
    "id_card": ["CN_ID"],
    "id_no": ["CN_ID"],
    "id_number": ["CN_ID"],
    "phone": ["PHONE"],
    "mobile": ["PHONE"],
    "手机号": ["PHONE"],
    "电话": ["PHONE"],
    "邮箱": ["EMAIL"],
    "mail": ["EMAIL"],
    "email": ["EMAIL"],
    "住址": ["ADDRESS_HINT"],
    "地址": ["ADDRESS_HINT"],
    "address": ["ADDRESS_HINT"],
    "bank_card": ["BANK_CARD"],
    "银行卡": ["BANK_CARD"],
    "card_no": ["BANK_CARD"],
    "account_no": ["BANK_CARD"],
    "账号": ["BANK_CARD"],
    "账户": ["BANK_CARD"],
    "消费": ["TRANSACTION"],
    "金额": ["TRANSACTION"],
    "支付": ["TRANSACTION"],
    "order": ["TRANSACTION"],
    "amount": ["TRANSACTION"],
    "balance": ["TRANSACTION"],
}

ENTITY_TO_ASSET = {
    "CN_ID": ("identity", "high", "high"),
    "BANK_CARD": ("financial", "high", "high"),
    "PHONE": ("contact", "medium", "high"),
    "EMAIL": ("contact", "medium", "medium"),
    "ADDRESS_HINT": ("location", "medium", "medium"),
    "NAME_HINT": ("identity", "medium", "medium"),
    "PASSWORD_HINT": ("credential", "high", "high"),
    "TRANSACTION": ("transaction", "low", "low"),
}

RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def _max_risk(a: str, b: str) -> str:
    return a if RISK_ORDER.get(a, 0) >= RISK_ORDER.get(b, 0) else b


def _split_sql_tuples(values_block: str) -> List[str]:
    tuples: List[str] = []
    depth = 0
    start = None
    in_quote = False
    i = 0
    while i < len(values_block):
        ch = values_block[i]
        if ch == "'":
            if in_quote and i + 1 < len(values_block) and values_block[i + 1] == "'":
                i += 2
                continue
            in_quote = not in_quote
        elif not in_quote:
            if ch == '(':
                if depth == 0:
                    start = i + 1
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0 and start is not None:
                    tuples.append(values_block[start:i])
                    start = None
        i += 1
    return tuples


def _parse_row(row_text: str) -> List[str]:
    reader = csv.reader(io.StringIO(row_text), delimiter=',', quotechar="'", doublequote=True, skipinitialspace=True)
    values = next(reader)
    result = []
    for value in values:
        raw = value.strip()
        result.append('' if raw.upper() == 'NULL' else raw)
    return result


def parse_insert_sql(content: str) -> List[Dict]:
    statements: List[Dict] = []
    for match in INSERT_RE.finditer(content):
        table_name = match.group(1).replace('`', '')
        columns = [item.strip().replace('`', '') for item in match.group(2).split(',') if item.strip()]
        rows = []
        for row_text in _split_sql_tuples(match.group(3)):
            row = _parse_row(row_text)
            if len(row) == len(columns):
                rows.append(row)
        if columns and rows:
            statements.append({"table_name": table_name, "columns": columns, "rows": rows})
    return statements


def _decode_text(raw_bytes: bytes) -> str:
    return raw_bytes.decode('utf-8', errors='ignore')


def _df_to_table(table_name: str, df: pd.DataFrame) -> Dict:
    cleaned = df.fillna('').astype(str)
    columns = [str(col) for col in cleaned.columns]
    rows = cleaned.values.tolist()
    return {"table_name": table_name, "columns": columns, "rows": rows}


def parse_csv_bytes(source_name: str, raw_bytes: bytes) -> List[Dict]:
    text = _decode_text(raw_bytes)
    df = pd.read_csv(io.StringIO(text), dtype=str).fillna('')
    return [_df_to_table(Path(source_name).stem or 'csv_table', df)] if len(df.columns) > 0 else []


def parse_json_bytes(source_name: str, raw_bytes: bytes) -> List[Dict]:
    text = _decode_text(raw_bytes)
    data = json.loads(text)
    tables: List[Dict] = []

    if isinstance(data, list):
        rows = [item for item in data if isinstance(item, dict)]
        if rows:
            tables.append(_df_to_table(Path(source_name).stem or 'json_table', pd.DataFrame(rows, dtype=str)))
        return tables

    if isinstance(data, dict):
        list_entries = {k: v for k, v in data.items() if isinstance(v, list)}
        if list_entries:
            for key, value in list_entries.items():
                rows = [item for item in value if isinstance(item, dict)]
                if rows:
                    tables.append(_df_to_table(str(key), pd.DataFrame(rows, dtype=str)))
            return tables
        tables.append(_df_to_table(Path(source_name).stem or 'json_object', pd.DataFrame([data], dtype=str)))
        return tables

    return []


def parse_xlsx_bytes(source_name: str, raw_bytes: bytes) -> List[Dict]:
    workbook = pd.read_excel(io.BytesIO(raw_bytes), sheet_name=None, dtype=str)
    tables: List[Dict] = []
    for sheet_name, df in workbook.items():
        if df is None or len(df.columns) == 0:
            continue
        tables.append(_df_to_table(f"{Path(source_name).stem}.{sheet_name}", df))
    return tables


def parse_structured_bytes(source_name: str, raw_bytes: bytes) -> List[Dict]:
    suffix = Path(source_name).suffix.lower()
    if suffix == '.sql':
        return parse_insert_sql(_decode_text(raw_bytes))
    if suffix == '.csv':
        return parse_csv_bytes(source_name, raw_bytes)
    if suffix == '.json':
        return parse_json_bytes(source_name, raw_bytes)
    if suffix == '.xlsx':
        return parse_xlsx_bytes(source_name, raw_bytes)
    raise ValueError('Unsupported structured file type. Use .sql/.csv/.json/.xlsx')


def _collect_name_signals(column_name: str) -> List[str]:
    hits: List[str] = []
    lowered = column_name.lower()
    for key, signals in COLUMN_SIGNAL_MAP.items():
        if key.lower() in lowered:
            for signal in signals:
                if signal not in hits:
                    hits.append(signal)
    return hits


def _preview(value: str, limit: int = 32) -> str:
    value = str(value)
    return value if len(value) <= limit else value[:limit] + '...'


def _normalize_value_findings(findings, allowed_entities: List[str] | None = None):
    normalized = []
    for finding in sorted(findings, key=lambda x: (x.start, -(x.end - x.start), -x.score)):
        if allowed_entities and finding.entity_type not in allowed_entities:
            continue
        overlap_cn_id = any(
            item.entity_type == 'CN_ID'
            and not (finding.end <= item.start or finding.start >= item.end)
            for item in findings
        )
        if finding.entity_type == 'BANK_CARD' and overlap_cn_id:
            continue
        normalized.append(finding)
    return normalized


def _assess_column(column_name: str, values: List[str], allowed_entities: List[str] | None = None) -> StructuredColumnResult:
    name_signals = _collect_name_signals(column_name)
    if allowed_entities:
        name_signals = [item for item in name_signals if item in allowed_entities]
    detected_entities: List[str] = []
    sample_hits: List[StructuredSampleHit] = []
    asset_type = 'general'
    sensitivity = 'low'
    risk_level = 'low'

    for idx, value in enumerate(values, start=1):
        findings = _normalize_value_findings(detect(str(value)), allowed_entities=allowed_entities)
        if findings:
            sample_hits.append(StructuredSampleHit(row_index=idx, value_preview=_preview(value), findings=findings))
        for finding in findings:
            if finding.entity_type not in detected_entities:
                detected_entities.append(finding.entity_type)
            mapped = ENTITY_TO_ASSET.get(finding.entity_type, ('general', 'low', 'low'))
            if asset_type == 'general':
                asset_type = mapped[0]
            sensitivity = _max_risk(sensitivity, mapped[1])
            risk_level = _max_risk(risk_level, mapped[2])

    for signal in name_signals:
        mapped = ENTITY_TO_ASSET.get(signal)
        if not mapped:
            continue
        if signal not in detected_entities:
            detected_entities.append(signal)
        if asset_type == 'general':
            asset_type = mapped[0]
        sensitivity = _max_risk(sensitivity, mapped[1])
        risk_level = _max_risk(risk_level, mapped[2])

    if asset_type == 'general' and any(token in column_name.lower() for token in ['消费', '金额', '支付', '订单', 'amount', 'balance']):
        asset_type = 'transaction'

    return StructuredColumnResult(
        column_name=column_name,
        asset_type=asset_type,
        sensitivity_level=sensitivity,
        risk_level=risk_level,
        detected_entities=detected_entities,
        name_signals=name_signals,
        sample_count=len(values),
        sample_hits=sample_hits[:5],
    )


def _build_table_map(statements: List[Dict]) -> Dict[str, Dict]:
    table_map: Dict[str, Dict] = {}
    for statement in statements:
        table = table_map.setdefault(statement['table_name'], {"columns": statement['columns'], "rows": []})
        table['rows'].extend(statement['rows'])
    return table_map


def _scan_table_map(source_name: str, statements: List[Dict], use_llm: bool = True, scene: str = 'database_export', allowed_entities: List[str] | None = None) -> StructuredReviewResponse:
    table_map = _build_table_map(statements)

    tables: List[StructuredTableResult] = []
    overall_risk = 'low'
    overall_recommendation = 'No high-risk structured assets were detected.'

    for table_name, payload in table_map.items():
        columns = payload['columns']
        rows = payload['rows']
        per_column_values: Dict[str, List[str]] = {name: [] for name in columns}
        for row in rows:
            for idx, column_name in enumerate(columns):
                if idx < len(row):
                    per_column_values[column_name].append(str(row[idx]))

        column_results = [_assess_column(name, values, allowed_entities=allowed_entities) for name, values in per_column_values.items()]
        table_risk = 'low'
        for column in column_results:
            table_risk = _max_risk(table_risk, column.risk_level)

        llm_summary = None
        summarized_columns = [
            {
                'column_name': c.column_name,
                'asset_type': c.asset_type,
                'risk_level': c.risk_level,
                'sensitivity_level': c.sensitivity_level,
                'detected_entities': c.detected_entities,
            }
            for c in column_results
        ]
        policy_hits = retrieve_policy_rules(
            scene=scene,
            table_name=table_name,
            column_summaries=summarized_columns,
        )
        policy_summary = summarize_policy_hits(policy_hits)
        compliance_basis: List[str] = list(policy_summary.get('basis', []))
        recommended_actions: List[str] = list(policy_summary.get('recommended_actions', []))
        llm_used = False
        decision = 'review'
        recommendation = 'Apply minimization and mask high-risk fields before any export.'
        if recommended_actions:
            recommendation = 'Recommended controls: ' + ', '.join(recommended_actions)
        table_risk = _max_risk(table_risk, policy_summary.get('overall_risk', 'low'))
        if table_risk == 'high':
            decision = 'block'
        elif table_risk == 'medium':
            decision = 'review'
        else:
            decision = 'allow'
        if use_llm:
            llm_result = structured_compliance_review(
                table_name=table_name,
                scene=scene,
                retrieved_rules=policy_hits,
                column_summaries=summarized_columns,
            )
            table_risk = _max_risk(table_risk, llm_result.get('risk_level', 'low'))
            decision = str(llm_result.get('decision') or decision)
            recommendation = str(llm_result.get('recommendation') or recommendation)
            llm_summary = llm_result.get('summary')
            compliance_basis = [str(x) for x in llm_result.get('compliance_basis', [])] or compliance_basis
            recommended_actions = [str(x) for x in llm_result.get('recommended_actions', []) if str(x).strip()] or recommended_actions
            llm_used = bool(llm_result.get('llm_used'))

        tables.append(
            StructuredTableResult(
                table_name=table_name,
                row_count=len(rows),
                decision=decision,
                overall_risk_level=table_risk,
                recommendation=recommendation,
                recommended_actions=recommended_actions,
                columns=column_results,
                llm_summary=llm_summary,
                compliance_basis=compliance_basis,
                policy_hits=policy_hits,
                llm_used=llm_used,
            )
        )
        overall_risk = _max_risk(overall_risk, table_risk)

    overall_decision = 'allow'
    if overall_risk == 'high':
        overall_decision = 'block'
        overall_recommendation = 'High-risk personal information assets detected. Mask, minimize, and gate exports with approval.'
    elif overall_risk == 'medium':
        overall_decision = 'review'
        overall_recommendation = 'Medium-risk structured assets detected. Limit fields to the minimum necessary.'

    return StructuredReviewResponse(
        source_name=source_name,
        statement_count=len(statements),
        table_count=len(tables),
        decision=overall_decision,
        overall_risk_level=overall_risk,
        recommendation=overall_recommendation,
        tables=tables,
    )


def scan_structured_tables(source_name: str, tables: List[Dict], use_llm: bool = True, scene: str = 'database_export', allowed_entities: List[str] | None = None) -> StructuredReviewResponse:
    statements = []
    for table in tables:
        columns = [str(x) for x in table.get('columns', [])]
        rows = [[str(cell) if cell is not None else '' for cell in row] for row in table.get('rows', [])]
        table_name = str(table.get('table_name') or 'table')
        if columns:
            statements.append({'table_name': table_name, 'columns': columns, 'rows': rows})
    return _scan_table_map(source_name=source_name, statements=statements, use_llm=use_llm, scene=scene, allowed_entities=allowed_entities)


def scan_structured_content(source_name: str, raw_bytes: bytes, use_llm: bool = True, scene: str = 'database_export', allowed_entities: List[str] | None = None) -> StructuredReviewResponse:
    statements = parse_structured_bytes(source_name, raw_bytes)
    return _scan_table_map(source_name=source_name, statements=statements, use_llm=use_llm, scene=scene, allowed_entities=allowed_entities)
