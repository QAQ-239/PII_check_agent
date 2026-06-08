import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.policy_engine import clear_policy_rule_cache, retrieve_policy_rules
from app.rule_ingest import (
    analyze_rule_text,
    approve_rule_drafts,
    delete_custom_rule,
    list_custom_rules,
    rollback_custom_rules,
    set_custom_rule_enabled,
)


class RuleIngestTests(unittest.TestCase):
    def tearDown(self):
        clear_policy_rule_cache()

    def test_analyze_rule_text_generates_reviewable_draft(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            response = analyze_rule_text(
                "包含身份证号和手机号的客户数据不得跨服务器传输，确需传输时必须脱敏并经过审批。",
                source_name="internal_policy.txt",
                output_dir=Path(tmp_dir),
                parser_mode="heuristic",
            )

            self.assertEqual(response.rule_count, 1)
            draft = response.drafts[0]
            self.assertEqual(draft.risk_level, "high")
            self.assertIn("CN_ID", draft.trigger_entities)
            self.assertIn("PHONE", draft.trigger_entities)
            self.assertIn("sharing", draft.scenes)
            self.assertTrue(Path(response.draft_file).exists())

    def test_approve_rule_drafts_makes_custom_rule_retrievable(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            custom_rules = Path(tmp_dir) / "custom_policy_rules.jsonl"
            response = analyze_rule_text(
                "客服工单中的手机号必须脱敏并保留审计记录。",
                source_name="ops_policy.txt",
                output_dir=Path(tmp_dir),
                parser_mode="heuristic",
            )

            with patch("app.rule_ingest.CUSTOM_RULES_PATH", new=custom_rules), patch(
                "app.policy_engine.CUSTOM_RULES_PATH",
                new=custom_rules,
            ):
                approve = approve_rule_drafts(response.drafts)
                self.assertEqual(approve.approved_count, 1)
                self.assertTrue(custom_rules.exists())

                hits = retrieve_policy_rules(
                    scene="customer_service",
                    table_name="service_ticket",
                    column_summaries=[
                        {
                            "column_name": "phone_number",
                            "detected_entities": ["PHONE"],
                        }
                    ],
                    top_k=20,
                )
                self.assertIn(approve.rule_ids[0], {hit["rule_id"] for hit in hits})

    def test_rule_management_disable_delete_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            custom_rules = Path(tmp_dir) / "custom_policy_rules.jsonl"
            response = analyze_rule_text(
                "客服工单中的手机号必须脱敏并保留审计记录。",
                source_name="ops_policy.txt",
                output_dir=Path(tmp_dir),
                parser_mode="heuristic",
            )

            with patch("app.rule_ingest.CUSTOM_RULES_PATH", new=custom_rules), patch(
                "app.policy_engine.CUSTOM_RULES_PATH",
                new=custom_rules,
            ):
                approve = approve_rule_drafts(response.drafts)
                rule_id = approve.rule_ids[0]
                self.assertEqual(len(list_custom_rules().rules), 1)

                set_custom_rule_enabled(rule_id, enabled=False, operator="tester")
                clear_policy_rule_cache()
                disabled_hits = retrieve_policy_rules(
                    scene="customer_service",
                    table_name="ticket",
                    column_summaries=[{"column_name": "phone_number", "detected_entities": ["PHONE"]}],
                    top_k=20,
                )
                self.assertNotIn(rule_id, {hit["rule_id"] for hit in disabled_hits})

                set_custom_rule_enabled(rule_id, enabled=True, operator="tester")
                delete_result = delete_custom_rule(rule_id, operator="tester")
                self.assertEqual(delete_result.rule_count, 0)
                self.assertEqual(len(list_custom_rules().rules), 0)

                rollback_custom_rules(delete_result.version.version_id, operator="tester")
                restored = list_custom_rules()
                self.assertEqual(len(restored.rules), 1)
                self.assertEqual(restored.rules[0]["rule_id"], rule_id)

    def test_analyze_rule_text_uses_llm_when_available(self):
        llm_json = """
        [
          {
            "title": "客户数据跨服务器传输控制",
            "category": "sharing",
            "scenes": ["sharing"],
            "trigger_entities": ["CN_ID", "PHONE"],
            "trigger_keywords": ["客户数据", "跨服务器传输"],
            "recommended_action": "block",
            "risk_level": "high",
            "content": "包含身份证号和手机号的客户数据不得跨服务器传输。",
            "confidence": "high",
            "evidence": "包含身份证号和手机号的客户数据不得跨服务器传输。"
          }
        ]
        """

        with tempfile.TemporaryDirectory() as tmp_dir, patch(
            "app.rule_ingest.llm_available",
            return_value=True,
        ), patch("app.rule_ingest._generate", return_value=llm_json):
            response = analyze_rule_text(
                "包含身份证号和手机号的客户数据不得跨服务器传输。",
                source_name="llm_policy.txt",
                output_dir=Path(tmp_dir),
                parser_mode="llm",
            )

            self.assertTrue(response.llm_used)
            self.assertEqual(response.parser_used, "llm")
            self.assertEqual(response.drafts[0].source, "custom_upload_llm")
            self.assertEqual(response.drafts[0].risk_level, "high")
            self.assertIn("CN_ID", response.drafts[0].trigger_entities)

    def test_rule_ingest_frontend_assets_present(self):
        template_text = Path("templates/index.html").read_text(encoding="utf-8")
        js_text = Path("static/rule_ingest_console.js").read_text(encoding="utf-8")

        self.assertIn('id="rule-ingest"', template_text)
        self.assertIn('id="rule-drafts"', template_text)
        self.assertIn('id="rule-active-list"', template_text)
        self.assertIn('id="rule-version-list"', template_text)
        self.assertIn('data-new-task-module="rule"', template_text)
        self.assertNotIn('id="rule-file"', template_text)
        self.assertNotIn('id="rule-parser-mode"', template_text)
        self.assertIn("/api/rule-ingest/approve", js_text)
        self.assertIn("/api/rule-ingest/rules", js_text)
        self.assertIn("/api/rule-ingest/rollback", js_text)
        self.assertIn("setDrafts", js_text)


if __name__ == "__main__":
    unittest.main()
