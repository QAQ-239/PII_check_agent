import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.main import api_server_scan_run
from app.models import RemoteServerConfig, ServerScanMySQLConfig, ServerScanRequest
from app.server_scan import run_server_scan


class ServerScanTests(unittest.TestCase):
    def test_run_server_scan_files_only_has_reasons_and_dimensions(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            root = tmp_path / "server"
            (root / "ops").mkdir(parents=True)
            (root / "data").mkdir(parents=True)
            (root / "ops" / "request.txt").write_text(
                "姓名：张三，身份证号11010519491231002X，手机号13800138000",
                encoding="utf-8",
            )
            (root / "data" / "customers.csv").write_text(
                "full_name,id_card_no,phone_number\n张三,11010519491231002X,13800138000\n",
                encoding="utf-8",
            )

            response = run_server_scan(
                ServerScanRequest(
                    root_path=str(root),
                    dimensions=["identity"],
                    structured_use_llm=False,
                    write_report=True,
                ),
                output_dir=tmp_path / "outputs",
            )

            self.assertEqual(response.requested_dimensions, ["identity"])
            self.assertEqual(response.summary.total_resources, 2)
            self.assertEqual(response.summary.scanned_resources, 2)
            self.assertTrue(all(item.reasons for item in response.resources))
            self.assertIsNotNone(response.report_file)
            saved = json.loads(Path(response.report_file).read_text(encoding="utf-8"))
            self.assertEqual(saved["requested_dimensions"], ["identity"])

    def test_run_server_scan_dimension_filters_text(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            root = tmp_path / "server"
            root.mkdir(parents=True)
            (root / "id_only.txt").write_text(
                "身份证号11010519491231002X",
                encoding="utf-8",
            )

            response = run_server_scan(
                ServerScanRequest(
                    root_path=str(root),
                    dimensions=["contact"],
                    structured_use_llm=False,
                    write_report=False,
                ),
                output_dir=tmp_path / "outputs",
            )

            self.assertEqual(response.resources[0].finding_count, 0)
            self.assertEqual(response.resources[0].risk_level, "low")
            self.assertTrue(
                "selected dimensions" in response.resources[0].reasons[0]
                or "所选维度" in response.resources[0].reasons[0]
            )

    def test_run_server_scan_mysql_with_mocked_manager(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)

            def fake_list_tables(config, database):
                return [{"table_name": "customer_profiles"}]

            def fake_fetch_payload(config, database, table, limit=200):
                return {
                    "table_name": f"{database}.{table}",
                    "columns": ["full_name", "phone_number"],
                    "rows": [["张三", "13800138000"]],
                }

            with patch("app.server_scan.list_tables", new=fake_list_tables), patch(
                "app.server_scan.fetch_table_payload",
                new=fake_fetch_payload,
            ):
                response = run_server_scan(
                    ServerScanRequest(
                        mysql=ServerScanMySQLConfig(
                            host="127.0.0.1",
                            port=3306,
                            user="root",
                            password="root123",
                            database="privacy_lab",
                            use_llm=False,
                        ),
                        write_report=False,
                    ),
                    output_dir=tmp_path / "outputs",
                )

            self.assertEqual(response.summary.total_resources, 1)
            self.assertEqual(response.summary.scanned_resources, 1)
            self.assertEqual(response.resources[0].source_kind, "mysql")
            self.assertEqual(response.resources[0].resource_type, "mysql_table")
            self.assertTrue(response.resources[0].reasons)

    def test_run_server_scan_remote_with_mocked_transport(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)

            def fake_list_remote_files(config):
                return ["/remote/audit/export.txt"]

            def fake_download_remote_file(config, remote_path, local_path):
                local_path.write_text(
                    "手机号13800138000，邮箱zhangsan@example.com",
                    encoding="utf-8",
                )

            with patch("app.server_scan._list_remote_files", new=fake_list_remote_files), patch(
                "app.server_scan._download_remote_file",
                new=fake_download_remote_file,
            ):
                response = run_server_scan(
                    ServerScanRequest(
                        remote_server=RemoteServerConfig(
                            host="10.0.0.12",
                            port=22,
                            username="audit",
                            password="secret",
                            root_path="/remote/audit",
                        ),
                        dimensions=["contact"],
                        write_report=False,
                    ),
                    output_dir=tmp_path / "outputs",
                )

            self.assertEqual(response.summary.scanned_resources, 1)
            self.assertEqual(response.resources[0].source_kind, "remote_file")
            self.assertTrue(response.resources[0].resource_id.startswith("ssh://audit@10.0.0.12:22"))
            self.assertTrue(response.resources[0].reasons)

    def test_api_server_scan_run_direct(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            root = tmp_path / "server"
            root.mkdir(parents=True)
            (root / "request.txt").write_text("手机号13800138000", encoding="utf-8")

            with patch("app.main.EXPORT_DIR", new=tmp_path / "exports"):
                response = api_server_scan_run(
                    ServerScanRequest(
                        root_path=str(root),
                        dimensions=["contact"],
                        structured_use_llm=False,
                        write_report=True,
                    )
                )

            self.assertEqual(response.summary.scanned_resources, 1)
            self.assertEqual(response.resources[0].resource_type, "text")
            self.assertEqual(response.requested_dimensions, ["contact"])

    def test_server_scan_frontend_assets_present(self):
        template_text = Path("templates/index.html").read_text(encoding="utf-8")
        insights_text = Path("static/insights_console.js").read_text(encoding="utf-8")
        self.assertIn('id="db-review"', template_text)
        self.assertIn('id="asset-history-list"', template_text)
        self.assertIn('data-new-task-module="asset"', template_text)
        self.assertNotIn('id="server-scan"', template_text)
        self.assertIn('/api/server-scan/run', insights_text)


if __name__ == "__main__":
    unittest.main()
