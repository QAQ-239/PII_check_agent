import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.history import list_history, mark_history_failed, mark_history_running, upsert_history
from app.main import _append_mysql_scan_history, _append_server_scan_history, _append_single_review_history
from app.models import (
    ActionType,
    AuditInfo,
    DetectionEngine,
    Finding,
    ReviewRequest,
    ReviewResponse,
    ServerScanResourceResult,
    ServerScanResponse,
    ServerScanSummary,
    StrictLevel,
    StructuredColumnResult,
    StructuredReviewResponse,
    StructuredTableResult,
)


class HistoryStatusTests(unittest.TestCase):
    def test_running_then_success_switches_to_completed(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            with patch("app.history.HISTORY_PATH", new=history_path):
                mark_history_running("task-1", "单条审核", "测试任务")
                upsert_history(
                    {
                        "id": "task-1",
                        "task": "单条审核",
                        "title": "测试任务",
                        "risk": "low",
                        "risk_counts": {"high": 0, "medium": 0, "low": 1},
                        "decision": "pass",
                        "summary": "完成",
                        "recommendation": "可放行。",
                        "detail": {"reason": "未命中需过滤内容。"},
                    }
                )
                rows = list_history()["rows"]

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "评测完成")
            self.assertEqual(rows[0]["score"], 100)

    def test_failed_reason_is_truncated_and_upserted(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            with patch("app.history.HISTORY_PATH", new=history_path):
                mark_history_running("task-2", "数据库扫描", "失败任务")
                mark_history_failed("task-2", "x" * 800)
                rows = list_history()["rows"]

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "评测失败")
            self.assertEqual(len(rows[0]["detail"]["reason"]), 500)

    def test_legacy_running_row_with_completed_payload_is_repaired(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            with patch("app.history.HISTORY_PATH", new=history_path):
                mark_history_running("task-3", "数据库扫描", "旧任务")
                upsert_history(
                    {
                        "id": "task-3",
                        "task": "数据库扫描",
                        "title": "旧任务",
                        "status": "评测中",
                        "risk": "high",
                        "risk_counts": {"high": 1, "medium": 0, "low": 2},
                        "decision": "block",
                        "summary": "字段数 3，高/中/低 1/0/2",
                        "recommendation": "数据库表存在高风险字段。",
                    }
                )
                rows = list_history()["rows"]

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "评测完成")
            self.assertEqual(rows[0]["score"], 87)

    def test_list_history_repairs_persisted_running_row_with_completed_payload(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            legacy = {
                "id": "task-4",
                "task": "数据库扫描",
                "title": "持久化旧任务",
                "status": "评测中",
                "risk": "high",
                "risk_counts": {"high": 1, "medium": 0, "low": 2},
                "decision": "block",
                "summary": "字段数 3，高/中/低 1/0/2",
                "recommendation": "数据库表存在高风险字段。",
            }
            history_path.write_text(__import__("json").dumps(legacy, ensure_ascii=False) + "\n", encoding="utf-8")
            with patch("app.history.HISTORY_PATH", new=history_path):
                rows = list_history()["rows"]
                stored = __import__("json").loads(history_path.read_text(encoding="utf-8").strip())

            self.assertEqual(rows[0]["status"], "评测完成")
            self.assertEqual(stored["status"], "评测完成")
            self.assertEqual(rows[0]["summary"], "字段数 3，高/中/低 1/0/2")

    def test_running_placeholder_is_not_misclassified_as_completed(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            with patch("app.history.HISTORY_PATH", new=history_path):
                row = mark_history_running("task-5", "数据库扫描", "运行中任务")
                rows = list_history()["rows"]

            self.assertEqual(row["status"], "评测中")
            self.assertEqual(rows[0]["status"], "评测中")
            self.assertEqual(rows[0]["decision"], "running")

    def test_mysql_history_writer_updates_running_row_with_full_report(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            response = StructuredReviewResponse(
                source_name="mysql://127.0.0.1:3306/demo/customer",
                statement_count=1,
                table_count=1,
                decision="block",
                overall_risk_level="high",
                recommendation="需要阻断。",
                tables=[
                    StructuredTableResult(
                        table_name="demo.customer",
                        row_count=10,
                        decision="block",
                        overall_risk_level="high",
                        recommendation="需要阻断。",
                        columns=[
                            StructuredColumnResult(
                                column_name="phone",
                                asset_type="contact",
                                sensitivity_level="medium",
                                risk_level="high",
                                detected_entities=["PHONE"],
                                name_signals=[],
                                sample_count=3,
                                sample_hits=[],
                            ),
                            StructuredColumnResult(
                                column_name="remark",
                                asset_type="general",
                                sensitivity_level="low",
                                risk_level="low",
                                detected_entities=[],
                                name_signals=[],
                                sample_count=3,
                                sample_hits=[],
                            ),
                        ],
                    )
                ],
            )
            with patch("app.history.HISTORY_PATH", new=history_path):
                mark_history_running("mysql-task", "数据库扫描", "客户表")
                _append_mysql_scan_history(response, task_name="客户表", dimensions=["contact"], history_id="mysql-task")
                rows = list_history()["rows"]

            self.assertEqual(rows[0]["id"], "mysql-task")
            self.assertEqual(rows[0]["status"], "评测完成")
            self.assertEqual(rows[0]["risk"], "high")
            self.assertEqual(rows[0]["decision"], "block")
            self.assertEqual(rows[0]["summary"], "字段数 2，高/中/低 1/0/1")
            self.assertEqual(rows[0]["risk_counts"], {"high": 1, "medium": 0, "low": 1})
            self.assertIn("phone 命中 PHONE", rows[0]["detail"]["reason"])
            self.assertIn("raw", rows[0]["detail"])
            self.assertEqual(rows[0]["detail"]["visuals"]["dimension_hits"], [{"dimension": "contact", "label": "联系类", "count": 1}])

    def test_server_scan_history_exposes_report_without_extra_visuals(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            response = ServerScanResponse(
                report_id="server-report",
                generated_at="2026-05-29T12:00:00",
                root_path="/srv/app",
                requested_dimensions=["contact"],
                summary=ServerScanSummary(
                    total_resources=2,
                    scanned_resources=2,
                    high_risk=0,
                    medium_risk=1,
                    low_risk=1,
                    block_count=0,
                    review_count=1,
                    pass_count=1,
                    error_count=0,
                ),
                resources=[
                    ServerScanResourceResult(
                        resource_id="/srv/app/customer.txt",
                        source_kind="file",
                        resource_type="text",
                        decision="review",
                        risk_level="medium",
                        finding_count=1,
                        summary="命中手机号",
                        reasons=["手机号命中规则"],
                        risk_counts={"high": 0, "medium": 1, "low": 0},
                        rule_hit_counts={"《个人信息保护法》第六条": 1},
                        finding_samples=[{"entity_type": "PHONE", "risk_level": "medium", "text_fragment": "138****8000"}],
                    ),
                    ServerScanResourceResult(
                        resource_id="/srv/app/readme.md",
                        source_kind="file",
                        resource_type="text",
                        decision="pass",
                        risk_level="low",
                        finding_count=0,
                        summary="未命中",
                    ),
                ],
                errors=[],
            )
            with patch("app.history.HISTORY_PATH", new=history_path):
                _append_server_scan_history(response, task_name="服务器客户文件", history_id="server-task")
                rows = list_history()["rows"]

            detail = rows[0]["detail"]
            self.assertEqual(rows[0]["id"], "server-task")
            self.assertEqual(rows[0]["status"], "评测完成")
            self.assertEqual(rows[0]["risk_counts"], {"high": 0, "medium": 1, "low": 0})
            self.assertIn("rule_hit_counts", detail)
            self.assertEqual(detail["visuals"]["dimension_hits"], [{"dimension": "contact", "label": "联系类", "count": 1}])

    def test_single_review_history_exposes_masked_download_without_extra_visuals(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            history_path = Path(tmp_dir) / "history.jsonl"
            export_dir = Path(tmp_dir) / "outputs"
            req = ReviewRequest(
                doc_id="doc-visual",
                text="张三的手机号是13800138000",
                strict_level=StrictLevel.medium,
                action=ActionType.detect_and_mask,
                detection_engine=DetectionEngine.rule,
                source_system="single-visual-task",
            )
            resp = ReviewResponse(
                decision="review",
                risk_level="medium",
                findings=[
                    Finding(
                        entity_type="PHONE",
                        start=6,
                        end=17,
                        score=0.96,
                        text_fragment="13800138000",
                        reason="命中手机号规则",
                    )
                ],
                masked_text="张三的手机号是***********",
                audit=AuditInfo(rule_version="test-rule", model_version="rule-engine-only", latency_ms=3),
            )

            with patch("app.history.HISTORY_PATH", new=history_path), patch("app.main.EXPORT_DIR", new=export_dir):
                _append_single_review_history(req, resp)
                rows = list_history()["rows"]

            detail = rows[0]["detail"]
            self.assertEqual(rows[0]["id"], "single-visual-task")
            self.assertEqual(rows[0]["status"], "评测完成")
            self.assertEqual(rows[0]["risk_counts"], {"high": 0, "medium": 1, "low": 0})
            self.assertEqual(detail["downloads"][0]["type"], "masked_text")
            self.assertTrue(detail["downloads"][0]["url"].startswith("/api/review/masked/"))
            self.assertTrue((export_dir / "single-visual-task_masked.txt").exists())
            self.assertNotIn("visuals", detail)


if __name__ == "__main__":
    unittest.main()
