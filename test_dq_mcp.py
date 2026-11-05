from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp.exceptions import ToolError

import dq_mcp


REPORT = {
    "passed": False,
    "evaluated": 4,
    "successful": 3,
    "failed": 1,
    "success_rate": 0.75,
    "failures": [{
        "expectation": "Column contains unexpected values",
        "column": "status",
        "details": {"bad_values": ["SENSITIVE_SAMPLE"]},
    }],
    "unexpected_extra": "SENSITIVE_SAMPLE",
}

PII_REPORT = {
    "source": "synthetic.json",
    "stats": {"source": "synthetic.json", "columns_scanned": 1, "findings": 1},
    "findings": [{
        "column": "email", "pattern": "email", "confidence": "HIGH",
        "risk": "CRITICAL", "matches": 1, "sample_size": 1, "match_pct": 100.0,
        "detection_source": "REGEX_RULE", "sample_match_1": "SENSITIVE_SAMPLE",
    }],
}

REMEDIATION_REPORT = {
    "source": "synthetic.csv", "mode": "redact", "pii_findings_count": 1,
    "total_cells_changed": 1,
    "remediation_summary": [{
        "column": "email", "pattern": "email", "detection_source": "REGEX_RULE",
        "strategy": "redact", "cells_changed": 1,
    }],
    "remediated_csv": "email\nSENSITIVE_SAMPLE\n",
}


class AdapterTests(unittest.IsolatedAsyncioTestCase):
    async def invoke(self, handler, operation=dq_mcp.validate_records, **kwargs):
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        with (
            patch.dict(os.environ, {
                "PII_SCANNER_API_URL": "https://example.test",
                "PII_SCANNER_API_KEY": "test-secret",
            }),
            patch("dq_mcp.httpx.AsyncClient", return_value=client),
        ):
            return await operation(**kwargs)

    async def test_validation_and_privacy(self):
        def handler(request):
            self.assertEqual(str(request.url), "https://example.test/quality/validate")
            self.assertEqual(request.headers["X-API-Key"], "test-secret")
            self.assertEqual(json.loads(request.content), {"records": [{"id": 1}]})
            return httpx.Response(200, json=REPORT)

        result = await self.invoke(handler, records=[{"id": 1}])
        self.assertEqual(result.success_rate, 0.75)
        self.assertEqual(result.failures[0].column, "status")
        self.assertNotIn("SENSITIVE_SAMPLE", result.model_dump_json())
        self.assertNotIn("details", result.model_dump_json())

    async def test_health(self):
        result = await self.invoke(
            lambda request: httpx.Response(200, json={"status": "ok", "extra": "hidden"}),
            operation=dq_mcp.check_service_health,
        )
        self.assertEqual(result.model_dump(), {"status": "ok"})

    async def test_http_failures_do_not_expose_response_body(self):
        for status in (401, 403, 400, 422, 500, 302):
            with self.subTest(status=status), self.assertRaises(ToolError) as caught:
                await self.invoke(
                    lambda request: httpx.Response(status, text="SENSITIVE_SAMPLE"),
                    records=[{"id": 1}],
                )
            self.assertNotIn("SENSITIVE_SAMPLE", str(caught.exception))
            self.assertNotIn("test-secret", str(caught.exception))

    async def test_network_errors(self):
        for exception, message in (
            (httpx.ConnectError("SENSITIVE_SAMPLE"), "Cannot reach"),
            (httpx.ReadTimeout("SENSITIVE_SAMPLE"), "timed out"),
        ):
            def handler(request):
                raise exception

            with self.subTest(message=message), self.assertRaisesRegex(ToolError, message):
                await self.invoke(handler, records=[{"id": 1}])

    async def test_bad_responses(self):
        for response in (httpx.Response(200, text="not json"), httpx.Response(200, json={"wrong": "shape"})):
            with self.subTest(response=response), self.assertRaises(ToolError):
                await self.invoke(lambda request: response, records=[{"id": 1}])

    async def test_input_limits_prevent_requests(self):
        with patch("dq_mcp._request") as request:
            for records in ([], [{}], [{"id": 1}] * 501, [{"value": "x" * 262144}], [{"value": float("nan")}]):
                with self.subTest(length=len(records)), self.assertRaises(ToolError):
                    await dq_mcp.validate_records(records)
            request.assert_not_called()

    async def test_invalid_base_urls(self):
        for url in ("file:///private", "https://user:secret@example.test", "http://localhost:bad", "https://example.test?key=secret"):
            with patch.dict(os.environ, {"PII_SCANNER_API_URL": url}), self.assertRaises(ToolError):
                await dq_mcp.check_service_health()

    async def test_scan_records_and_text_filter_samples(self):
        for operation, arguments, endpoint in (
            (dq_mcp.scan_records, {"records": [{"email": "synthetic@example.test"}]}, "/scan/records"),
            (dq_mcp.scan_text, {"text": "synthetic@example.test"}, "/scan/text"),
        ):
            for include_details in (False, True):
                def handler(request):
                    self.assertEqual(request.url.path, endpoint)
                    return httpx.Response(200, json=PII_REPORT)

                with self.subTest(endpoint=endpoint, include_details=include_details):
                    result = await self.invoke(handler, operation=operation, include_details=include_details, **arguments)
                    self.assertEqual(result.stats.findings, 1)
                    self.assertEqual("SENSITIVE_SAMPLE" in result.model_dump_json(), include_details)

    async def test_scan_text_input_validation(self):
        for text in ("   ", "x" * 262144):
            with self.assertRaises(ToolError), patch("dq_mcp._request") as request:
                await dq_mcp.scan_text(text)
                request.assert_not_called()

    async def test_file_validation_and_scan_multipart(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "synthetic.csv").write_text("id,status\nA,ready\n", encoding="utf-8")
            with patch.dict(os.environ, {"PII_SCANNER_MCP_INPUT_DIR": folder}):
                for operation, endpoint, response in (
                    (dq_mcp.validate_file, "/quality/validate/file", REPORT),
                    (dq_mcp.scan_file, "/scan/file", PII_REPORT),
                ):
                    def handler(request):
                        self.assertEqual(request.url.path, endpoint)
                        self.assertIn("multipart/form-data", request.headers["Content-Type"])
                        self.assertIn(b'filename="synthetic.csv"', request.content)
                        self.assertIn(b"id,status", request.content)
                        return httpx.Response(200, json=response)

                    result = await self.invoke(handler, operation=operation, file_path="synthetic.csv")
                    self.assertNotIn("SENSITIVE_SAMPLE", result.model_dump_json())

    async def test_file_access_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "empty.csv").touch()
            Path(folder, "large.csv").write_text("x" * 65, encoding="utf-8")
            Path(folder, "private.env").write_text("synthetic", encoding="utf-8")
            with (
                patch.dict(os.environ, {"PII_SCANNER_MCP_INPUT_DIR": folder}),
                patch("dq_mcp.MAX_FILE_BYTES", 64),
                patch("dq_mcp._request") as request,
            ):
                for name in ("../outside.csv", str(Path(folder).parent / "outside.csv"), "private.env", "missing.csv", "empty.csv", "large.csv"):
                    with self.subTest(name=name), self.assertRaises(ToolError):
                        await dq_mcp.validate_file(name)
                request.assert_not_called()

    async def test_uploaded_file_uses_separate_sandbox(self):
        with tempfile.TemporaryDirectory() as input_folder, tempfile.TemporaryDirectory() as upload_folder:
            Path(upload_folder, "synthetic-id.csv").write_text("id,status\nA,ready\n", encoding="utf-8")
            with patch.dict(os.environ, {
                "PII_SCANNER_MCP_INPUT_DIR": input_folder,
                "PII_SCANNER_MCP_UPLOAD_DIR": upload_folder,
            }):
                upload = dq_mcp._upload("uploads/synthetic-id.csv")
                self.assertIn(b"id,status", upload["file"][1])
                for name in ("uploads/../outside.csv", "uploads/../../outside.csv", "../outside.csv"):
                    with self.subTest(name=name), self.assertRaises(ToolError):
                        dq_mcp._upload(name)

    async def test_symlink_cannot_escape_input_root(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as outside:
            target = Path(outside, "synthetic.csv")
            target.write_text("id\nA\n", encoding="utf-8")
            link = Path(folder, "link.csv")
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("Creating symlinks is not permitted in this Windows environment.")
            with patch.dict(os.environ, {"PII_SCANNER_MCP_INPUT_DIR": folder}), self.assertRaises(ToolError):
                dq_mcp._upload("link.csv")

    async def test_analysis_requires_provider_consent(self):
        with patch("dq_mcp._request") as request:
            for checks in ([], ["invalid"], ["narrative"], ["auto_expectations"], ["anomaly", "semantic_pii"]):
                with self.subTest(checks=checks), self.assertRaises(ToolError):
                    await dq_mcp.analyze_records([{"id": "A"}], checks)
            request.assert_not_called()

    async def test_analysis_all_options_and_privacy(self):
        report = {
            "source": "synthetic.json", "checks_run": sorted(dq_mcp.ANALYSIS_CHECKS),
            "errors": {"narrative": "SENSITIVE_SAMPLE"},
            "narrative": "SENSITIVE_SAMPLE",
            "anomalies": [{"column": "quantity", "anomalous_row_count": 1, "sample_anomalous_values": ["SENSITIVE_SAMPLE"], "explanation": "SENSITIVE_SAMPLE"}],
            "plausibility_issues": [{"column": "quantity", "severity": "HIGH", "example": "SENSITIVE_SAMPLE"}],
            "auto_expectations": {"proposed_count": 2, "executed_count": 2, "passed": 1, "failed": 1, "success_rate": 0.5, "error": "SENSITIVE_SAMPLE", "outcomes": ["SENSITIVE_SAMPLE"]},
        }
        def handler(request):
            self.assertEqual(request.url.path, "/quality/ai-analysis/file")
            for check in dq_mcp.ANALYSIS_CHECKS:
                self.assertEqual(request.url.params[check], "true")
            self.assertEqual(request.url.params.get_list("known_pii_columns"), ["email", "phone"])
            return httpx.Response(200, json=report)

        for include_details in (False, True):
            result = await self.invoke(
                handler, operation=dq_mcp.analyze_records, records=[{"id": "A"}],
                checks=sorted(dq_mcp.ANALYSIS_CHECKS), known_pii_columns=["email", "phone"],
                allow_external_ai=True, include_details=include_details,
            )
            self.assertEqual("SENSITIVE_SAMPLE" in json.dumps(result), include_details)
            self.assertEqual(result["auto_expectations"]["failed"], 1)

    async def test_analyze_file_uses_allowed_upload_and_longer_timeout(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "synthetic.csv").write_text("quantity\n1\n", encoding="utf-8")
            with (
                patch.dict(os.environ, {"PII_SCANNER_MCP_INPUT_DIR": folder}),
                patch("dq_mcp._request", return_value={"checks_run": ["anomaly"], "errors": {}}) as request,
            ):
                result = await dq_mcp.analyze_file("synthetic.csv", ["anomaly"])
                self.assertEqual(result["checks_run"], ["anomaly"])
                self.assertEqual(request.call_args.kwargs["timeout"], 300)
                self.assertIn("file", request.call_args.kwargs["files"])

    async def test_remediation_confirmation_and_salt_required(self):
        with patch("dq_mcp._request") as request:
            with self.assertRaisesRegex(ToolError, "approval"):
                await dq_mcp.remediate_file("synthetic.csv")
            with patch.dict(os.environ, {"PII_SCANNER_HASH_SALT": ""}), self.assertRaisesRegex(ToolError, "HASH_SALT"):
                await dq_mcp.remediate_file("synthetic.csv", mode="hash", confirmed=True)
            request.assert_not_called()

    async def test_remediation_modes_data_opt_in_and_header(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "synthetic.csv")
            original = "email\nsynthetic@example.test\n"
            path.write_text(original, encoding="utf-8")
            with patch.dict(os.environ, {"PII_SCANNER_MCP_INPUT_DIR": folder, "PII_SCANNER_HASH_SALT": "synthetic-test-salt"}):
                for mode in ("redact", "mask_last4", "hash"):
                    for include_data in (False, True):
                        def handler(request):
                            self.assertEqual(request.url.path, "/remediate/file")
                            self.assertEqual(request.url.params["mode"], mode)
                            self.assertEqual(request.url.params["include_review"], "false")
                            self.assertNotIn("synthetic-test-salt", str(request.url))
                            if mode == "hash":
                                self.assertEqual(request.headers["X-Remediation-Salt"], "synthetic-test-salt")
                            return httpx.Response(200, json={**REMEDIATION_REPORT, "mode": mode}, headers={"X-Remediation-Salt-Accepted": "true"})

                        result = await self.invoke(
                            handler, operation=dq_mcp.remediate_file, file_path="synthetic.csv",
                            mode=mode, include_review=False, confirmed=True, include_data=include_data,
                        )
                        self.assertEqual("SENSITIVE_SAMPLE" in result.model_dump_json(), include_data)
                        self.assertEqual(path.read_text(encoding="utf-8"), original)

    async def test_new_tools_reject_unexpected_api_reports(self):
        with self.assertRaises(ToolError):
            await self.invoke(lambda request: httpx.Response(200, json={}), operation=dq_mcp.scan_text, text="synthetic")
        with self.assertRaises(ToolError):
            await self.invoke(lambda request: httpx.Response(200, json={}), operation=dq_mcp.analyze_records, records=[{"id": "A"}], checks=["anomaly"])

    async def test_hash_rejects_old_api_without_header_acknowledgment(self):
        with (
            patch.dict(os.environ, {"PII_SCANNER_HASH_SALT": "synthetic-test-salt"}),
            patch("dq_mcp._upload", return_value={"file": ("synthetic.csv", b"id\nA\n", "text/csv")}),
            self.assertRaisesRegex(ToolError, "Update/restart"),
        ):
            await self.invoke(
                lambda request: httpx.Response(200, json=REMEDIATION_REPORT),
                operation=dq_mcp.remediate_file, file_path="synthetic.csv", mode="hash", confirmed=True,
            )


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_stdio_discovery_schema_and_error(self):
        parameters = StdioServerParameters(
            command=sys.executable,
            args=[str(Path(dq_mcp.__file__).resolve())],
            env={"PII_SCANNER_API_URL": "invalid-url"},
        )
        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                self.assertEqual({tool.name for tool in tools}, {
                    "check_service_health", "validate_records", "validate_file",
                    "scan_records", "scan_text", "scan_file", "analyze_file",
                    "analyze_records", "remediate_file",
                })
                validate = next(tool for tool in tools if tool.name == "validate_records")
                self.assertTrue(validate.annotations.readOnlyHint)
                self.assertIsNotNone(validate.outputSchema)
                self.assertEqual(validate.inputSchema["properties"]["records"]["maxItems"], 500)
                remediate = next(tool for tool in tools if tool.name == "remediate_file")
                self.assertFalse(remediate.annotations.readOnlyHint)
                self.assertFalse(remediate.annotations.destructiveHint)
                for tool in tools:
                    self.assertIsNotNone(tool.outputSchema)
                invalid = await session.call_tool("validate_records", {"records": []})
                self.assertTrue(invalid.isError)
                unavailable = await session.call_tool("check_service_health", {})
                self.assertTrue(unavailable.isError)


class HTTPTransportTests(unittest.TestCase):
    def create_client(self):
        from starlette.testclient import TestClient
        from mcp_http import create_app

        with patch.dict(os.environ, {
            "PII_SCANNER_MCP_KEY": "synthetic-mcp-key-with-at-least-32-characters",
            "PII_SCANNER_MCP_ALLOWED_HOSTS": "testserver",
            "PII_SCANNER_MCP_ALLOWED_ORIGINS": "https://approved.example.test",
        }):
            return TestClient(create_app())

    def test_http_startup_requires_dedicated_key(self):
        from mcp_http import create_app

        for key in ("", "short"):
            with patch.dict(os.environ, {"PII_SCANNER_MCP_KEY": key}), self.assertRaises(RuntimeError):
                create_app()

    def test_http_health_and_authentication(self):
        with self.create_client() as client:
            self.assertEqual(client.get("/health").status_code, 200)
            for method in ("GET", "POST", "DELETE"):
                self.assertEqual(client.request(method, "/mcp").status_code, 401)
                self.assertEqual(client.request(method, "/mcp", headers={"X-API-Key": "wrong"}).status_code, 401)

    def test_http_upload_is_authenticated_bounded_and_removable(self):
        from mcp_http import create_app
        from starlette.testclient import TestClient

        api_key = "synthetic-mcp-key-with-at-least-32-characters"
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
            "PII_SCANNER_MCP_KEY": api_key,
            "PII_SCANNER_MCP_ALLOWED_HOSTS": "testserver",
            "PII_SCANNER_MCP_ALLOWED_ORIGINS": "https://approved.example.test",
            "PII_SCANNER_MCP_UPLOAD_DIR": folder,
        }), patch("dq_mcp.MAX_FILE_BYTES", 64):
            with TestClient(create_app()) as client:
                unauthenticated = client.post("/upload", headers={
                    "X-Upload-Filename": "synthetic.csv",
                    "Content-Type": "application/octet-stream",
                }, content=b"id,status\nA,ready\n")
                self.assertEqual(unauthenticated.status_code, 401)

                headers = {
                    "X-API-Key": api_key,
                    "X-Upload-Filename": "synthetic.csv",
                    "Content-Type": "application/octet-stream",
                }
                uploaded = client.post("/upload", headers=headers, content=b"id,status\nA,ready\n")
                self.assertEqual(uploaded.status_code, 200)
                details = uploaded.json()
                self.assertEqual(details["filename"], "synthetic.csv")
                self.assertEqual(dq_mcp._upload(details["file_path"])["file"][1], b"id,status\nA,ready\n")

                too_large = client.post("/upload", headers=headers, content=b"x" * 65)
                self.assertEqual(too_large.status_code, 413)
                deleted = client.delete(f"/upload/{details['upload_id']}", headers={"X-API-Key": api_key})
                self.assertEqual(deleted.status_code, 200)
                with self.assertRaises(ToolError):
                    dq_mcp._upload(details["file_path"])

    def test_http_discovery_and_structured_tool_call(self):
        headers = {
            "X-API-Key": "synthetic-mcp-key-with-at-least-32-characters",
            "Accept": "application/json, text/event-stream",
        }
        with self.create_client() as client:
            initialized = client.post("/mcp", headers=headers, json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
            })
            self.assertEqual(initialized.status_code, 200)
            self.assertNotIn("mcp-session-id", initialized.headers)
            listed = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            self.assertEqual(len(listed.json()["result"]["tools"]), 9)
            with patch("dq_mcp._request", return_value=REPORT):
                result = client.post("/mcp", headers=headers, json={
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "validate_records", "arguments": {"records": [{"id": "A"}]}},
                })
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json()["result"]["structuredContent"]["failed"], 1)
                self.assertNotIn("SENSITIVE_SAMPLE", result.text)

    def test_http_host_origin_validation_and_bearer_key(self):
        headers = {
            "Authorization": "Bearer synthetic-mcp-key-with-at-least-32-characters",
            "Accept": "application/json, text/event-stream",
        }
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        with self.create_client() as client:
            self.assertEqual(client.post("/mcp", headers=headers, json=body).status_code, 200)
            bad_host = client.post("/mcp", headers={**headers, "Host": "untrusted.example.test"}, json=body)
            self.assertEqual(bad_host.status_code, 421)
            bad_origin = client.post("/mcp", headers={**headers, "Origin": "https://untrusted.example.test"}, json=body)
            self.assertEqual(bad_origin.status_code, 403)
            upload_headers = {**headers, "X-Upload-Filename": "synthetic.csv", "Content-Type": "application/octet-stream"}
            bad_upload_host = client.post("/upload", headers={**upload_headers, "Host": "untrusted.example.test"}, content=b"id\nA\n")
            self.assertEqual(bad_upload_host.status_code, 421)
            bad_upload_origin = client.post("/upload", headers={**upload_headers, "Origin": "https://untrusted.example.test"}, content=b"id\nA\n")
            self.assertEqual(bad_upload_origin.status_code, 403)


class ExistingAPITests(unittest.IsolatedAsyncioTestCase):
    async def invoke_api(self, operation, **kwargs):
        from api import app

        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app))
        with (
            patch.dict(os.environ, {
                "PII_SCANNER_API_URL": "http://testserver",
                "PII_SCANNER_API_KEY": "synthetic-test-key",
            }),
            patch("dq_mcp.httpx.AsyncClient", return_value=client),
        ):
            return await operation(**kwargs)

    async def test_real_scanner_anomaly_and_remediation_workflows(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "synthetic.csv")
            original = "email\nsynthetic@example.test\n"
            path.write_text(original, encoding="utf-8")
            with patch.dict(os.environ, {"PII_SCANNER_MCP_INPUT_DIR": folder, "PII_SCANNER_HASH_SALT": "synthetic-test-salt"}):
                for operation, arguments in (
                    (dq_mcp.scan_records, {"records": [{"email": "synthetic@example.test"}]}),
                    (dq_mcp.scan_text, {"text": "synthetic@example.test"}),
                    (dq_mcp.scan_file, {"file_path": "synthetic.csv"}),
                ):
                    with self.subTest(operation=operation.__name__):
                        report = await self.invoke_api(operation, **arguments)
                        self.assertGreater(report.stats.findings, 0)
                        self.assertIsNone(report.details)
                quality = await self.invoke_api(dq_mcp.validate_file, file_path="synthetic.csv")
                self.assertTrue(quality.passed)
                for operation, arguments in (
                    (dq_mcp.analyze_file, {"file_path": "synthetic.csv"}),
                    (dq_mcp.analyze_records, {"records": [{"quantity": number} for number in range(20)]}),
                ):
                    report = await self.invoke_api(operation, checks=["anomaly"], **arguments)
                    self.assertEqual(report["checks_run"], ["anomaly"])
                    self.assertEqual(report["errors"], {})
                for mode in ("redact", "mask_last4", "hash"):
                    report = await self.invoke_api(
                        dq_mcp.remediate_file, file_path="synthetic.csv", mode=mode,
                        confirmed=True, include_data=True,
                    )
                    self.assertGreater(report.total_cells_changed, 0)
                    self.assertNotIn("synthetic@example.test", report.remediated_csv)
                    self.assertEqual(path.read_text(encoding="utf-8"), original)

    async def test_all_ai_flags_against_real_endpoint_with_mocked_models(self):
        with (
            patch("api.generate_narrative", return_value="Synthetic narrative"),
            patch("api.detect_anomalies", return_value=[]),
            patch("api.assess_semantic_pii_risk", return_value=[]),
            patch("api.assess_regulatory_risk", return_value=[]),
            patch("api.detect_quasi_identifiers", return_value=[]),
            patch("api.detect_format_anomalies", return_value=[]),
            patch("api.assess_value_plausibility", return_value=[]),
            patch("api.detect_consistency_violations", return_value=[]),
            patch("api.assess_completeness", return_value=[]),
            patch("api.run_auto_expectations", return_value=SimpleNamespace(
                specs=[], outcomes=[], report=None, error="", diagnostic={},
            )),
        ):
            result = await self.invoke_api(
                dq_mcp.analyze_records, records=[{"id": "A"}],
                checks=sorted(dq_mcp.ANALYSIS_CHECKS), allow_external_ai=True, include_details=True,
            )
            self.assertEqual(set(result["checks_run"]), dq_mcp.ANALYSIS_CHECKS)
            self.assertEqual(result["errors"], {})
            self.assertEqual(result["details"]["narrative"], "Synthetic narrative")

    async def test_api_remediation_accepts_header_salt(self):
        from api import app
        import pandas as pd

        with (
            patch.dict(os.environ, {"PII_SCANNER_API_KEY": "synthetic-test-key"}),
            patch("api.scan_dataframe", return_value=([], {"columns_scanned": 1, "findings": 0})),
            patch("api.remediate_dataframe", return_value=(pd.DataFrame({"id": ["A"]}), [])) as remediate,
        ):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
                response = await client.post(
                    "http://testserver/remediate/file?mode=hash",
                    headers={"X-API-Key": "synthetic-test-key", "X-Remediation-Salt": "synthetic-header-salt"},
                    files={"file": ("synthetic.csv", b"id\nA\n", "text/csv")},
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["X-Remediation-Salt-Accepted"], "true")
                self.assertEqual(remediate.call_args.kwargs["hash_salt"], "synthetic-header-salt")

    async def test_real_api_baseline_success_failure_and_auth(self):
        from api import app

        for records, expected_passed in (
            ([{"id": "A", "status": "ready"}, {"id": "B", "status": "ready"}], True),
            ([{"id": "A", "status": None}, {"id": "A", "status": None}], False),
        ):
            client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app))
            with (
                self.subTest(passed=expected_passed),
                patch.dict(os.environ, {
                    "PII_SCANNER_API_URL": "http://testserver",
                    "PII_SCANNER_API_KEY": "synthetic-test-key",
                }),
                patch("dq_mcp.httpx.AsyncClient", return_value=client),
            ):
                result = await dq_mcp.validate_records(records)
                self.assertEqual(result.passed, expected_passed)
                self.assertGreater(result.evaluated, 0)
                self.assertEqual(result.successful + result.failed, result.evaluated)
                if not expected_passed:
                    self.assertEqual({failure.column for failure in result.failures}, {"id", "status"})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
            with patch.dict(os.environ, {"PII_SCANNER_API_KEY": "synthetic-test-key"}):
                response = await client.post("http://testserver/quality/validate", json={"records": [{"id": 1}]})
                self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()