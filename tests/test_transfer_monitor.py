import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.main import api_transfer_monitor_run
from app.models import RemoteServerConfig, TransferEndpoint, TransferItemRequest, TransferMonitorRequest
from app.transfer_monitor import run_transfer_monitor


class TransferMonitorTests(unittest.TestCase):
    def _request(self, **kwargs) -> TransferMonitorRequest:
        payload = dict(
            source=TransferEndpoint(name="server-a", host="10.0.0.1", path="/data/outbound"),
            target=TransferEndpoint(name="server-b", host="10.0.0.2", path="/data/inbound"),
            items=[],
            dimensions=["identity", "contact"],
            write_report=False,
        )
        payload.update(kwargs)
        return TransferMonitorRequest(**payload)

    def test_run_transfer_monitor_local_item(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            item_path = tmp_path / "export.txt"
            item_path.write_text("姓名：张三，手机号13800138000", encoding="utf-8")

            response = run_transfer_monitor(
                self._request(items=[TransferItemRequest(local_path=str(item_path), label="客户导出")]),
                output_dir=tmp_path / "outputs",
            )

            self.assertEqual(response.summary.scanned_items, 1)
            self.assertEqual(response.items[0].monitoring_action, "review_transfer")
            self.assertTrue(response.items[0].reasons)
            self.assertIn("跨服务器传输", response.items[0].reasons[0])
            self.assertTrue(response.reasons)
            self.assertTrue(response.validation_guide)

    def test_run_transfer_monitor_dimension_filter(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            item_path = tmp_path / "id_only.txt"
            item_path.write_text("身份证号11010519491231002X", encoding="utf-8")

            response = run_transfer_monitor(
                self._request(
                    items=[TransferItemRequest(local_path=str(item_path))],
                    dimensions=["contact"],
                ),
                output_dir=tmp_path / "outputs",
            )

            self.assertEqual(response.items[0].risk_level, "low")
            self.assertEqual(response.items[0].monitoring_action, "allow_transfer")
            self.assertTrue(response.reasons)

    def test_run_transfer_monitor_remote_item_with_mock(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)

            def fake_download(config, remote_path, local_path):
                local_path.write_text("银行卡号6222020202020202001", encoding="utf-8")

            with patch("app.transfer_monitor._download_remote_file", new=fake_download):
                response = run_transfer_monitor(
                    self._request(
                        items=[
                            TransferItemRequest(
                                label="远程导出文件",
                                remote_server=RemoteServerConfig(
                                    host="10.0.0.3",
                                    port=22,
                                    username="audit",
                                    password="secret",
                                    root_path="/export/bank.txt",
                                ),
                            )
                        ],
                        dimensions=["financial"],
                    ),
                    output_dir=tmp_path / "outputs",
                )

            self.assertEqual(response.summary.scanned_items, 1)
            self.assertTrue(response.items[0].source_resource_id.startswith("ssh://audit@10.0.0.3:22"))
            self.assertEqual(response.items[0].monitoring_action, "block_transfer")
            self.assertTrue(response.reasons)

    def test_api_transfer_monitor_run_direct(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            item_path = tmp_path / "payload.json"
            item_path.write_text('[{"email":"zhangsan@example.com"}]', encoding="utf-8")

            with patch("app.main.EXPORT_DIR", new=tmp_path / "exports"):
                response = api_transfer_monitor_run(
                    self._request(items=[TransferItemRequest(local_path=str(item_path))])
                )

            self.assertEqual(response.summary.scanned_items, 1)
            self.assertIn(response.overall_decision, {"allow", "review", "block"})
            self.assertTrue(response.reasons)


if __name__ == "__main__":
    unittest.main()
