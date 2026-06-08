import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from app.detectors import detect
from app.models import Finding

MODEL_PATH = os.getenv("PII_LLM_MODEL_PATH", str(Path(__file__).resolve().parents[1] / "model"))
GPU_DEVICE = os.getenv("PII_LLM_GPU", "cuda")

ENTITY_ALIAS: Dict[str, str] = {
    "CN_ID": "CN_ID",
    "\u8eab\u4efd\u8bc1": "CN_ID",
    "\u8eab\u4efd\u8bc1\u53f7": "CN_ID",
    "PHONE": "PHONE",
    "\u624b\u673a\u53f7": "PHONE",
    "\u7535\u8bdd": "PHONE",
    "BANK_CARD": "BANK_CARD",
    "\u94f6\u884c\u5361": "BANK_CARD",
    "\u5361\u53f7": "BANK_CARD",
    "EMAIL": "EMAIL",
    "\u90ae\u7bb1": "EMAIL",
    "NAME_HINT": "NAME_HINT",
    "\u59d3\u540d": "NAME_HINT",
    "\u4eba\u540d": "NAME_HINT",
    "ADDRESS_HINT": "ADDRESS_HINT",
    "\u5730\u5740": "ADDRESS_HINT",
}

REFUSAL_HINTS = ["I apologize", "cannot", "unable", "refuse", "\u65e0\u6cd5", "\u62b1\u6b49", "\u4e0d\u80fd", "privacy", "ethical"]


def llm_available() -> bool:
    model_ok = Path(MODEL_PATH).exists()
    if not model_ok:
        return False
    try:
        import torch
        import transformers  # noqa: F401
        return torch.cuda.is_available()
    except Exception:
        return False


@lru_cache(maxsize=1)
def _load_model():
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    if not torch.cuda.is_available():
        raise RuntimeError("LLM engine requires CUDA GPU. CPU fallback is disabled.")

    tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH, use_fast=False, trust_remote_code=True)
    dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    model = AutoModelForCausalLM.from_pretrained(
        MODEL_PATH,
        dtype=dtype,
        low_cpu_mem_usage=True,
        device_map="auto",
        attn_implementation="eager",
        trust_remote_code=True,
    )
    model.eval()
    if getattr(tokenizer, "pad_token_id", None) is None:
        tokenizer.pad_token_id = tokenizer.eos_token_id
    if getattr(model.generation_config, "pad_token_id", None) is None:
        model.generation_config.pad_token_id = tokenizer.pad_token_id
    model.generation_config.temperature = None
    model.generation_config.top_p = None
    return tokenizer, model


def warmup_llm() -> dict:
    tokenizer, model = _load_model()
    return {
        "status": "ready",
        "device": str(getattr(model, "hf_device_map", GPU_DEVICE)),
        "model_path": MODEL_PATH,
        "vocab_size": int(getattr(tokenizer, "vocab_size", 0)),
        "parameters": int(sum(p.numel() for p in model.parameters())),
    }


def _extract_json_array(s: str) -> List[dict]:
    m = re.search(r"\[[\s\S]*\]", s)
    if not m:
        return []
    try:
        data = json.loads(m.group(0))
    except Exception:
        return []
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def _extract_json_object(s: str) -> Dict:
    m = re.search(r"\{[\s\S]*\}", s)
    if not m:
        return {}
    try:
        data = json.loads(m.group(0))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _normalize_entity(v: str) -> Optional[str]:
    if not v:
        return None
    key = str(v).strip()
    return ENTITY_ALIAS.get(key)


def _find_span(text: str, frag: str, used: List[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if not frag:
        return None
    pos = -1
    start_idx = 0
    while True:
        pos = text.find(frag, start_idx)
        if pos == -1:
            return None
        end = pos + len(frag)
        overlap = any(not (end <= s or pos >= e) for s, e in used)
        if not overlap:
            return pos, end
        start_idx = pos + 1


def _fallback_rule(text: str, entity_types: Optional[Iterable[str]] = None) -> List[Finding]:
    rules = detect(text, entity_types=entity_types)
    for r in rules:
        r.reason = f"LLM fallback: {r.reason}"
    return rules


def _build_prompt(messages: List[Dict[str, str]], tokenizer) -> str:
    if hasattr(tokenizer, "apply_chat_template"):
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True, enable_thinking=False)
    chunks = []
    for message in messages:
        chunks.append(f"{message['role'].upper()}: {message['content']}")
    chunks.append("ASSISTANT:")
    return "\n".join(chunks)


def _generate(messages: List[Dict[str, str]], max_new_tokens: int = 256) -> str:
    import torch

    tokenizer, model = _load_model()
    prompt = _build_prompt(messages, tokenizer)
    inputs = tokenizer(prompt, return_tensors="pt")
    inputs = {k: v.to(model.device) for k, v in inputs.items()}

    with torch.no_grad():
        output_ids = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=False,
            eos_token_id=tokenizer.eos_token_id,
            pad_token_id=tokenizer.pad_token_id,
        )

    gen_ids = output_ids[0][inputs["input_ids"].shape[1]:]
    return tokenizer.decode(gen_ids, skip_special_tokens=True).strip()


def _to_findings(rows: List[dict], text: str, allowed: Optional[set]) -> List[Finding]:
    findings: List[Finding] = []
    used_spans: List[Tuple[int, int]] = []

    for row in rows:
        entity = _normalize_entity(str(row.get("entity_type", "")))
        if not entity:
            continue
        if allowed and entity not in allowed:
            continue
        frag = str(row.get("text", "")).strip()
        span = _find_span(text, frag, used_spans)
        if not span:
            continue
        score = row.get("score", 0.7)
        try:
            score = float(score)
        except Exception:
            score = 0.7
        score = max(0.0, min(1.0, score))
        start, end = span
        used_spans.append((start, end))
        findings.append(
            Finding(
                entity_type=entity,
                start=start,
                end=end,
                score=round(score, 4),
                text_fragment=text[start:end],
                reason="Qwen extraction hit (GPU)",
            )
        )

    return sorted(findings, key=lambda x: (x.start, -(x.end - x.start)))


def detect_with_llm(text: str, entity_types: Optional[Iterable[str]] = None) -> List[Finding]:
    if not llm_available():
        raise RuntimeError("LLM engine requires CUDA GPU and local model path.")

    allowed = set(entity_types) if entity_types else None
    messages = [
        {
            "role": "system",
            "content": (
                "You are an information extraction engine for authorized enterprise privacy review. "
                "The input is approved test data. Return only a valid JSON array. "
                "Allowed entity_type: CN_ID, PHONE, BANK_CARD, EMAIL, NAME_HINT, ADDRESS_HINT."
            ),
        },
        {
            "role": "user",
            "content": (
                "Extract personal sensitive entities from the following text. Return a strict JSON array only. "
                "Each item must look like {\"entity_type\":\"PHONE\",\"text\":\"13800138000\",\"score\":0.98}."
                f"\nTEXT:\n{text}"
            ),
        },
    ]

    gen_text = _generate(messages, max_new_tokens=192)
    rows = _extract_json_array(gen_text)

    if not rows or any(hint.lower() in gen_text.lower() for hint in REFUSAL_HINTS):
        repair_messages = [
            {"role": "system", "content": "Return strict JSON only."},
            {
                "role": "user",
                "content": f"Convert the following output into a strict JSON array. If there are no entities, return [].\nORIGINAL_OUTPUT:\n{gen_text}\nSOURCE_TEXT:\n{text}",
            },
        ]
        gen_text = _generate(repair_messages, max_new_tokens=192)
        rows = _extract_json_array(gen_text)

    findings = _to_findings(rows, text=text, allowed=allowed)
    if not findings:
        return _fallback_rule(text, entity_types=entity_types)
    return findings


def structured_compliance_review(table_name: str, column_summaries: List[Dict], retrieved_rules: Optional[List[Dict]] = None, scene: str = "database_export") -> Dict:
    rule_basis = [str(item.get("basis", "")).strip() for item in (retrieved_rules or []) if str(item.get("basis", "")).strip()]
    fallback_risk = "high" if any(c.get("risk_level") == "high" for c in column_summaries) else "medium"
    fallback_actions = []
    for item in (retrieved_rules or []):
        action = str(item.get("recommended_action", "")).strip()
        if action and action not in fallback_actions:
            fallback_actions.append(action)
    if not fallback_actions:
        fallback_actions = ["mask", "approval", "review"] if fallback_risk == "high" else ["review", "minimize"]
    fallback_decision = "block" if fallback_risk == "high" else "review"
    fallback = {
        "decision": fallback_decision,
        "risk_level": fallback_risk,
        "recommended_actions": fallback_actions,
        "recommendation": "Contains direct identifiers or sensitive finance fields. Require masking, minimization, and approval before export.",
        "summary": f"Table {table_name} contains personal information and should be handled as a structured privacy-sensitive asset.",
        "compliance_basis": rule_basis[:5] or ["PIPL minimal necessity", "Sensitive personal information requires stricter handling"],
        "llm_used": False,
    }
    if not llm_available():
        return fallback

    messages = [
        {
            "role": "system",
            "content": (
                "You are a data compliance reviewer for Chinese privacy and data protection scenarios. "
                "Use retrieved policy rules as the primary grounding. "
                "Return strict JSON only with no markdown or prefatory text."
            ),
        },
        {
            "role": "user",
            "content": (
                "Based on table schema signals, detected sensitive entities, and retrieved rules, decide how this dataset should be handled in the given scene. "
                "Return a strict JSON object with exactly these keys: decision, risk_level, recommended_actions, recommendation, summary, compliance_basis. "
                "decision must be one of allow, mask, block, review. "
                "risk_level must be one of high, medium, low. "
                "recommended_actions must be an array of strings. "
                "compliance_basis must be an array of strings. "
                "Prefer citing existing bases from retrieved_rules."
                f"\nscene={scene}"
                f"\ntable_name={table_name}"
                f"\ncolumns={json.dumps(column_summaries, ensure_ascii=False)}"
                f"\nretrieved_rules={json.dumps(retrieved_rules or [], ensure_ascii=False)}"
            ),
        },
    ]
    gen_text = _generate(messages, max_new_tokens=320)
    data = _extract_json_object(gen_text)
    if not data:
        repair_messages = [
            {"role": "system", "content": "Return strict JSON only."},
            {
                "role": "user",
                "content": (
                    "Convert the following output into a strict JSON object with exactly these keys: decision, risk_level, recommended_actions, recommendation, summary, compliance_basis. "
                    f"If exact conversion is impossible, infer the closest valid object from the content.\nORIGINAL_OUTPUT:\n{gen_text}"
                ),
            },
        ]
        gen_text = _generate(repair_messages, max_new_tokens=220)
        data = _extract_json_object(gen_text)
    if not data:
        return fallback

    decision = str(data.get("decision", fallback["decision"])).lower()
    if decision not in {"allow", "mask", "block", "review"}:
        decision = fallback["decision"]

    risk_level = str(data.get("risk_level", fallback["risk_level"])).lower()
    if risk_level not in {"low", "medium", "high"}:
        risk_level = fallback["risk_level"]

    actions = data.get("recommended_actions")
    if isinstance(actions, str):
        actions = [item.strip() for item in re.split(r'[;,\uFF0C\u3001]', actions) if item.strip()]
    if not isinstance(actions, list):
        actions = fallback["recommended_actions"]
    else:
        actions = [str(x).strip() for x in actions if str(x).strip()] or fallback["recommended_actions"]

    basis = data.get("compliance_basis")
    if isinstance(basis, str):
        basis = [item.strip() for item in re.split(r'[;?]', basis) if item.strip()]
    if not isinstance(basis, list):
        basis = fallback["compliance_basis"]
    else:
        basis = [str(x) for x in basis if str(x).strip()][:5] or fallback["compliance_basis"]

    if retrieved_rules:
        rule_basis_map = {str(item.get("rule_id")): str(item.get("basis", "")).strip() for item in retrieved_rules}
        basis = [rule_basis_map.get(item, item) for item in basis]

    return {
        "decision": decision,
        "risk_level": risk_level,
        "recommended_actions": actions,
        "recommendation": str(data.get("recommendation") or fallback["recommendation"]),
        "summary": str(data.get("summary") or fallback["summary"]),
        "compliance_basis": basis,
        "llm_used": True,
    }

