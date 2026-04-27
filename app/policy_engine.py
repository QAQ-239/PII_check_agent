import json
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

RULES_PATH = Path(__file__).resolve().parent.parent / 'knowledge' / 'policy_rules.jsonl'
RISK_ORDER = {'low': 0, 'medium': 1, 'high': 2}


def _max_risk(a: str, b: str) -> str:
    return a if RISK_ORDER.get(a, 0) >= RISK_ORDER.get(b, 0) else b


@lru_cache(maxsize=1)
def load_policy_rules() -> List[Dict]:
    rules: List[Dict] = []
    if not RULES_PATH.exists():
        return rules
    with RULES_PATH.open('r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get('rule_id'):
                rules.append(obj)
    return rules


def retrieve_policy_rules(scene: str, table_name: str, column_summaries: List[Dict], top_k: int = 8) -> List[Dict]:
    rules = load_policy_rules()
    entities = {entity for col in column_summaries for entity in col.get('detected_entities', [])}
    column_names = [str(col.get('column_name', '')) for col in column_summaries]
    joined_text = (' '.join([scene, table_name] + column_names)).lower()

    ranked = []
    for rule in rules:
        score = 0
        if scene in rule.get('scenes', []):
            score += 5
        elif any(str(s) in scene for s in rule.get('scenes', [])):
            score += 3

        trigger_entities = set(rule.get('trigger_entities', []))
        score += len(entities & trigger_entities) * 4

        score += sum(1 for kw in rule.get('trigger_keywords', []) if str(kw).lower() in joined_text) * 2
        if rule.get('risk_level') == 'high':
            score += 1
        if score > 0:
            ranked.append((score, rule))

    ranked.sort(key=lambda item: (item[0], RISK_ORDER.get(item[1].get('risk_level', 'low'), 0)), reverse=True)

    selected: List[Dict] = []
    seen = set()
    for score, rule in ranked:
        if rule['rule_id'] in seen:
            continue
        seen.add(rule['rule_id'])
        selected.append({
            'rule_id': rule['rule_id'],
            'title': rule.get('title', ''),
            'basis': rule.get('basis', ''),
            'risk_level': rule.get('risk_level', 'low'),
            'recommended_action': rule.get('recommended_action', ''),
            'content': rule.get('content', ''),
            'score': score,
        })
        if len(selected) >= top_k:
            break
    return selected


def summarize_policy_hits(rules: List[Dict]) -> Dict:
    overall_risk = 'low'
    actions: List[str] = []
    basis: List[str] = []
    for rule in rules:
        overall_risk = _max_risk(overall_risk, str(rule.get('risk_level', 'low')))
        action = str(rule.get('recommended_action', '')).strip()
        if action and action not in actions:
            actions.append(action)
        item_basis = str(rule.get('basis', '')).strip()
        if item_basis and item_basis not in basis:
            basis.append(item_basis)
    return {
        'overall_risk': overall_risk,
        'recommended_actions': actions,
        'basis': basis,
    }
