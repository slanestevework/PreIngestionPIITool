import asyncio
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace
import json
import os
import unittest

import httpx
from fastapi.testclient import TestClient

import server


TOOL = {"name": "validate_records", "description": "Synthetic DQ check", "inputSchema": {"type": "object", "properties": {"records": {"type": "array", "minItems": 1}}, "required": ["records"]}}
ANALYZE_FILE_TOOL = {
    "name": "analyze_file", "description": "Analyze uploaded data quality",
    "inputSchema": {
        "type": "object",
        "properties": {
            "file_path": {"type": "string"},
            "checks": {"type": "array", "items": {"type": "string"}},
            "allow_external_ai": {"type": "boolean"},
            "include_details": {"type": "boolean"},
        },
        "required": ["file_path", "checks"],
    },
}


class ClientTests(unittest.TestCase):
    def setUp(self):
        server.SESSIONS.clear()
        self.client = TestClient(server.app)
        initialized = self.client.get("/api/state")
        self.cookie_header = initialized.headers["set-cookie"]
        state = initialized.json()
        self.headers = {"Origin": "http://testserver", "X-CSRF-Token": state["csrf"]}

    def test_csrf_and_host_protection(self):
        self.assertEqual(self.client.post("/api/connect", json={"endpoint": "https://example.test/mcp"}).status_code, 403)
        self.assertEqual(self.client.get("/api/state", headers={"Host": "untrusted.test"}).status_code, 400)

    def test_basic_auth_gate_and_public_health_probe(self):
        with patch.dict(os.environ, {"MCP_WORKBENCH_USERNAME": "demo", "MCP_WORKBENCH_PASSWORD": "synthetic-password"}):
            client = TestClient(server.app)
            unauthorized = client.get("/api/state")
            self.assertEqual(unauthorized.status_code, 401)
            self.assertIn("Basic", unauthorized.headers["www-authenticate"])
            self.assertEqual(client.get("/healthz").status_code, 200)
            self.assertEqual(client.get("/api/state", auth=("demo", "synthetic-password")).status_code, 200)

    def test_configured_public_origin_supports_edge_tls(self):
        with patch.dict(os.environ, {"MCP_WORKBENCH_ORIGIN": "https://workbench.example.test"}):
            state = self.client.get("/api/state").json()
            headers = {"Origin": "https://workbench.example.test", "X-CSRF-Token": state["csrf"]}
            with patch("server.mcp_request", new=AsyncMock(return_value={"server_name": "Synthetic", "tools": [TOOL]})):
                response = self.client.post("/api/connect", headers=headers, json={
                    "endpoint": "https://example.test/mcp", "api_key": "synthetic-secret",
                })
            self.assertEqual(response.status_code, 200)

    def test_server_managed_mcp_key_is_used_and_endpoint_is_pinned(self):
        with patch.dict(os.environ, {
            "MCP_WORKBENCH_MCP_KEY": "synthetic-managed-key",
            "MCP_WORKBENCH_USERNAME": "demo",
            "MCP_WORKBENCH_PASSWORD": "synthetic-password",
            "MCP_URL": "http://pii-scanner-mcp/mcp",
        }):
            state = self.client.get("/api/state", auth=("demo", "synthetic-password")).json()
            self.assertTrue(state["mcp_key_managed"])
            self.assertEqual(state["endpoint"], "http://pii-scanner-mcp/mcp")
            headers = {"Origin": "http://testserver", "X-CSRF-Token": state["csrf"]}
            with patch("server.mcp_request", new=AsyncMock(return_value={"server_name": "Synthetic", "tools": [TOOL]})) as connect_request:
                response = self.client.post("/api/connect", headers=headers, auth=("demo", "synthetic-password"), json={
                    "endpoint": "https://attacker.example/mcp", "api_key": "untrusted-browser-key",
                })
            self.assertEqual(response.status_code, 200)
            self.assertEqual(connect_request.await_args.args[:2], ("http://pii-scanner-mcp/mcp", "synthetic-managed-key"))
            self.assertNotIn("synthetic-managed-key", response.text)

    def test_attached_complete_dq_prompt_requires_consent_for_ai_checks(self):
        session = next(iter(server.SESSIONS.values()))
        session.tools = [{"name": "validate_file"}, {"name": "analyze_file"}]
        session.model = {"endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-key", "deployment": "synthetic"}
        upload_id = "e" * 32
        session.uploads[upload_id] = {"filename": "synthetic.csv", "file_path": "uploads/synthetic.csv", "size": 12}
        request = {"message": "Run a complete DQ assessment.", "upload_ids": [upload_id]}
        with patch("server.advance_agent", new=AsyncMock(return_value={"messages": []})) as advance:
            response = self.client.post("/api/chat", headers=self.headers, json=request)
            self.assertEqual(response.status_code, 200)
            prompt = session.history[-1]["content"]
            self.assertIn("cross-column consistency", prompt)
            self.assertIn("LLM-generated expectations", prompt)
            self.assertIn("include_details=false", prompt)

            request["allow_external_ai"] = True
            response = self.client.post("/api/chat", headers=self.headers, json=request)
            self.assertEqual(response.status_code, 200)
            prompt = session.history[-1]["content"]
            for check in server.COMPLETE_DQ_CHECKS:
                self.assertIn(check, prompt)
            self.assertIn("Do not omit checks", prompt)
            self.assertIn("allow_external_ai=true", prompt)
            request["include_details"] = True
            response = self.client.post("/api/chat", headers=self.headers, json=request)
            self.assertEqual(response.status_code, 200)
            prompt = session.history[-1]["content"]
            self.assertIn("include_details=true", prompt)
            self.assertTrue(session.include_details_consent)
            self.assertEqual(advance.await_count, 3)

    def test_analyze_file_details_argument_is_pinned_to_consent(self):
        for consent, expected in ((False, False), (True, True)):
            session = server.BrowserSession()
            session.tools = [ANALYZE_FILE_TOOL]
            session.active_tools = ["analyze_file"]
            session.include_details_consent = consent
            proposed_data = {
                "type": "function_call", "name": "analyze_file", "call_id": "details-call",
                "arguments": json.dumps({"file_path": "uploads/sample.csv", "checks": ["anomaly"], "include_details": not consent}),
            }
            proposed = SimpleNamespace(**proposed_data, model_dump=lambda **kwargs: proposed_data)
            response = SimpleNamespace(output=[proposed], output_text="")
            with patch("server.model_response", new=AsyncMock(return_value=response)):
                asyncio.run(server.advance_agent(session))
            self.assertEqual(session.pending["arguments"]["include_details"], expected)

    def test_state_exposes_active_progress_without_credentials(self):
        session = next(iter(server.SESSIONS.values()))
        session.progress = {"active": True, "message": "Running validate_file on the MCP server."}
        response = self.client.get("/api/state")
        self.assertEqual(response.json()["progress"], session.progress)
        self.assertNotIn("api_key", response.text)

    def test_pipeline_link_is_configurable_https_only(self):
        with patch.dict(os.environ, {"MCP_BROWSER_DEMO_URL": "https://demo.example.test/pipeline"}):
            self.assertEqual(server.demo_pipeline_url(), "https://demo.example.test/pipeline")
        for value in ("http://demo.example.test", "javascript:alert(1)", "https://user:secret@demo.example.test"):
            with self.subTest(value=value), patch.dict(os.environ, {"MCP_BROWSER_DEMO_URL": value}):
                self.assertEqual(server.demo_pipeline_url(), "")

    def test_remediated_artifact_is_downloadable_from_local_session(self):
        session = next(iter(server.SESSIONS.values()))
        artifact_id = "d" * 32
        content = "id,email\nA,redacted@example.test\n"
        session.artifacts[artifact_id] = {
            "id": artifact_id, "filename": "remediated_sample.csv", "size": len(content),
            "row_count": 1, "columns": ["id", "email"], "preview": [["A", "redacted@example.test"]],
            "has_more": False, "content": content,
        }
        response = self.client.get(f"/api/artifacts/{artifact_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, content)
        self.assertIn('attachment; filename="remediated_sample.csv"', response.headers["content-disposition"])

    def test_connection_credentials_never_return_to_browser(self):
        with patch("server.mcp_request", new=AsyncMock(return_value={"server_name": "Synthetic", "tools": [TOOL]})):
            response = self.client.post("/api/connect", headers=self.headers, json={"endpoint": "https://example.test/mcp", "api_key": "synthetic-secret"})
            self.assertEqual(response.status_code, 200)
            state = self.client.get("/api/state")
            self.assertNotIn("synthetic-secret", state.text)
            self.assertNotIn("synthetic-secret", response.text)
            self.assertTrue(state.json()["connected"])
            self.assertIn("HttpOnly", self.cookie_header)
            self.assertIn("SameSite=strict", self.cookie_header)

    def test_remembered_credentials_restore_without_exposing_keys_or_reusing_consent(self):
        class MemoryKeyring:
            def __init__(self):
                self.values = {}

            def get_password(self, service, account):
                return self.values.get((service, account))

            def set_password(self, service, account, value):
                self.values[(service, account)] = value

            def delete_password(self, service, account):
                self.values.pop((service, account), None)

        store = MemoryKeyring()
        server.SESSIONS.clear()
        with patch("server._secure_credential_store", return_value=store):
            client = TestClient(server.app)
            state = client.get("/api/state").json()
            headers = {"Origin": "http://testserver", "X-CSRF-Token": state["csrf"]}
            discovery = {"server_name": "Synthetic", "tools": [TOOL]}
            with patch("server.mcp_request", new=AsyncMock(return_value=discovery)) as connect_request:
                connected = client.post("/api/connect", headers=headers, json={
                    "endpoint": "https://example.test/mcp", "api_key": "synthetic-mcp-secret", "remember": True,
                })
                self.assertEqual(connected.status_code, 200)
                self.assertEqual(connect_request.await_args.args[1], "synthetic-mcp-secret")

            self.assertNotIn("synthetic-mcp-secret", client.get("/api/state").text)
            server.SESSIONS.clear()
            restored = client.get("/api/state").json()
            self.assertEqual(restored["endpoint"], "https://example.test/mcp")
            self.assertTrue(restored["mcp_credential_saved"])
            self.assertNotIn("synthetic-mcp-secret", json.dumps(restored))
            headers["X-CSRF-Token"] = restored["csrf"]
            with patch("server.mcp_request", new=AsyncMock(return_value=discovery)) as connect_request:
                connected = client.post("/api/connect", headers=headers, json={
                    "endpoint": "https://example.test/mcp", "remember": True,
                })
                self.assertEqual(connected.status_code, 200)
                self.assertEqual(connect_request.await_args.args[1], "synthetic-mcp-secret")

            model = client.post("/api/model", headers=headers, json={
                "endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-model-secret",
                "deployment": "test-model", "consent": True, "remember": True,
            })
            self.assertEqual(model.status_code, 200)
            self.assertNotIn("synthetic-model-secret", client.get("/api/state").text)
            server.SESSIONS.clear()
            restored = client.get("/api/state").json()
            self.assertFalse(restored["model_configured"])
            self.assertTrue(restored["azure_credential_saved"])
            self.assertEqual(restored["azure_deployment"], "test-model")
            headers["X-CSRF-Token"] = restored["csrf"]
            missing_consent = client.post("/api/model", headers=headers, json={
                "endpoint": "https://synthetic.openai.azure.com", "deployment": "test-model", "consent": False,
            })
            self.assertEqual(missing_consent.status_code, 400)
            restored_model = client.post("/api/model", headers=headers, json={
                "endpoint": "https://synthetic.openai.azure.com", "deployment": "test-model", "consent": True,
            })
            self.assertEqual(restored_model.status_code, 200)
            self.assertEqual(next(iter(server.SESSIONS.values())).model["api_key"], "synthetic-model-secret")
            self.assertNotIn("synthetic-model-secret", restored_model.text)
            with patch("server.mcp_request", new=AsyncMock(return_value=discovery)):
                disconnected = client.post("/api/disconnect", headers=headers, json={})
            self.assertEqual(disconnected.status_code, 200)
            self.assertEqual(store.values, {})

    def test_uploaded_file_is_available_to_chat_only_through_approved_tool(self):
        file_tool = {
            "name": "validate_file", "description": "Validate an uploaded file",
            "inputSchema": {"type": "object", "properties": {"file_path": {"type": "string"}}, "required": ["file_path"]},
        }
        self.prepare_agent()
        session = next(iter(server.SESSIONS.values()))
        session.tools = [file_tool]
        upload_id = "a" * 32
        upload_path = f"uploads/{upload_id}.csv"
        with patch("server.mcp_upload", new=AsyncMock(return_value={
            "upload_id": upload_id, "file_path": upload_path, "filename": "synthetic.csv", "size": 18,
        })) as upload:
            attached = self.client.post("/api/upload", headers={**self.headers, "X-File-Name": "synthetic.csv", "Content-Type": "application/octet-stream"}, content=b"id,status\nA,ready\n")
        self.assertEqual(attached.status_code, 200)
        upload.assert_awaited_once()

        proposed_output = {"type": "function_call", "name": "validate_file", "call_id": "call_file", "arguments": json.dumps({"file_path": upload_path})}
        proposed = SimpleNamespace(**proposed_output, model_dump=lambda **kwargs: proposed_output)
        final = SimpleNamespace(output=[], output_text="The synthetic file was validated.")
        with patch("server.model_response", new=AsyncMock(side_effect=[SimpleNamespace(output=[proposed], output_text=""), final])), patch(
            "server.mcp_request", new=AsyncMock(return_value={"structuredContent": {"passed": False, "failed": 1}})
        ) as tool:
            chat = self.client.post("/api/chat", headers=self.headers, json={
                "message": "Create a DQ report for this file.", "tool_names": ["validate_file"], "upload_ids": [upload_id],
            })
            self.assertEqual(chat.status_code, 200)
            user_message = next(item["content"] for item in session.history if item.get("role") == "user")
            self.assertIn(upload_path, user_message)
            self.assertIn("allow_external_ai=false", user_message)
            pending = chat.json()["pending"]
            tool.assert_not_called()
            approved = self.client.post("/api/approve", headers=self.headers, json={"approval_id": pending["id"], "approved": True})
            self.assertEqual(approved.status_code, 200)
            self.assertEqual(approved.json()["messages"][-1]["content"], "The synthetic file was validated.")
            tool.assert_awaited_once()

        with patch("server.mcp_delete_upload", new=AsyncMock()) as delete:
            removed = self.client.delete(f"/api/upload/{upload_id}", headers=self.headers)
        self.assertEqual(removed.status_code, 200)
        delete.assert_awaited_once()

    def test_remediation_approval_can_return_local_csv_without_sending_it_to_model(self):
        remediation_tool = {
            "name": "remediate_file", "description": "Create a remediated CSV",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"}, "mode": {"type": "string"},
                    "include_data": {"type": "boolean"}, "confirmed": {"type": "boolean"},
                },
                "required": ["file_path"],
            },
        }
        session = next(iter(server.SESSIONS.values()))
        session.tools = [remediation_tool]
        session.active_tools = ["remediate_file"]
        session.endpoint, session.api_key = "https://example.test/mcp", "synthetic-mcp-key"
        session.model = {"endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-model-key", "deployment": "test", "api_version": "2025-04-01-preview"}
        session.pending = {
            "id": "pending-remediation", "call_id": "call-remediation", "name": "remediate_file",
            "arguments": {"file_path": "uploads/source.csv", "mode": "redact", "include_data": False},
        }
        csv_content = "id,email\nA,synthetic-private@example.test\n"
        remote_result = {
            "structuredContent": {"source": "source.csv", "mode": "redact", "total_cells_changed": 1, "remediation_summary": [], "remediated_csv": csv_content},
            "content": [{"type": "text", "text": csv_content}], "isError": False,
        }
        final = SimpleNamespace(output=[], output_text="The remediated CSV is ready for download.")
        with patch("server.mcp_request", new=AsyncMock(return_value=remote_result)) as tool, patch(
            "server.model_response", new=AsyncMock(return_value=final)
        ):
            response = self.client.post("/api/approve", headers=self.headers, json={
                "approval_id": "pending-remediation", "approved": True, "include_data": True,
            })

        self.assertEqual(response.status_code, 200)
        actual_arguments = tool.await_args.kwargs["arguments"]
        self.assertTrue(actual_arguments["include_data"])
        self.assertNotIn("synthetic-private@example.test", session.history[-1]["output"])
        self.assertNotIn("synthetic-private@example.test", json.dumps(session.trace))
        artifact = response.json()["artifacts"][0]
        self.assertEqual(artifact["preview"][0][1], "synthetic-private@example.test")
        download = self.client.get(f"/api/artifacts/{artifact['id']}")
        self.assertEqual(download.text, csv_content)

    def test_remediation_csv_is_not_returned_without_explicit_checkbox(self):
        session = next(iter(server.SESSIONS.values()))
        session.tools = [{
            "name": "remediate_file", "inputSchema": {
                "type": "object", "properties": {
                    "file_path": {"type": "string"}, "include_data": {"type": "boolean"},
                }, "required": ["file_path"],
            },
        }]
        session.active_tools = ["remediate_file"]
        session.endpoint, session.api_key = "https://example.test/mcp", "synthetic-mcp-key"
        session.model = {"endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-model-key", "deployment": "test", "api_version": "2025-04-01-preview"}
        session.pending = {
            "id": "pending-no-csv", "call_id": "call-no-csv", "name": "remediate_file",
            "arguments": {"file_path": "uploads/source.csv", "include_data": True},
        }
        final = SimpleNamespace(output=[], output_text="Remediation summary ready.")
        with patch("server.mcp_request", new=AsyncMock(return_value={"structuredContent": {"total_cells_changed": 1}})) as tool, patch(
            "server.model_response", new=AsyncMock(return_value=final)
        ):
            response = self.client.post("/api/approve", headers=self.headers, json={
                "approval_id": "pending-no-csv", "approved": True, "include_data": False,
            })
        self.assertEqual(response.status_code, 200)
        self.assertFalse(tool.await_args.kwargs["arguments"]["include_data"])
        self.assertEqual(response.json()["artifacts"], [])

    def prepare_quick_analysis(self):
        session = next(iter(server.SESSIONS.values()))
        upload_id = "c" * 32
        file_path = f"uploads/{upload_id}.csv"
        approval_id = "synthetic-analysis-approval"
        session.tools = [ANALYZE_FILE_TOOL]
        session.active_tools = ["analyze_file"]
        session.endpoint = "https://example.test/mcp"
        session.api_key = "synthetic-mcp-key"
        session.model = {"endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-model-key", "deployment": "test", "api_version": "2025-04-01-preview"}
        session.uploads = {upload_id: {"upload_id": upload_id, "file_path": file_path, "filename": "synthetic.csv", "size": 18}}
        session.analysis_approval_id = approval_id
        session.messages = [{"role": "assistant", "content": "Do you approve this analysis call?", "analysis_approval_id": approval_id}]
        return session, approval_id, file_path

    @staticmethod
    def proposed_analysis(arguments):
        output = {"type": "function_call", "name": "analyze_file", "call_id": "call_analysis", "arguments": json.dumps(arguments)}
        proposed = SimpleNamespace(**output, model_dump=lambda **kwargs: output)
        return SimpleNamespace(output=[proposed], output_text="")

    def test_one_click_approval_runs_one_bounded_analysis_and_cannot_replay(self):
        session, approval_id, file_path = self.prepare_quick_analysis()
        arguments = {
            "file_path": file_path,
            "checks": ["anomaly", "narrative", "format_check", "plausibility", "consistency", "completeness", "auto_expectations"],
            "allow_external_ai": True,
            "include_details": False,
        }
        final = SimpleNamespace(output=[], output_text="The approved DQ analysis is complete.")
        with patch("server.model_response", new=AsyncMock(side_effect=[self.proposed_analysis(arguments), final])), patch(
            "server.mcp_request", new=AsyncMock(return_value={"structuredContent": {"findings": {}, "checks_run": ["anomaly"]}})
        ) as tool:
            response = self.client.post("/api/approve-analysis", headers=self.headers, json={"approval_id": approval_id})
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json()["quick_approved"])
            self.assertIsNone(response.json()["pending"])
            self.assertEqual(response.json()["messages"][-1]["content"], "The approved DQ analysis is complete.")
            self.assertTrue(response.json()["trace"][0]["approved"])
            self.assertIsNone(session.analysis_approval_id)
            self.assertIn("I approve one AI-assisted DQ analysis", session.history[0]["content"])
            tool.assert_awaited_once_with(session.endpoint, session.api_key, name="analyze_file", arguments=arguments)

            replay = self.client.post("/api/approve-analysis", headers=self.headers, json={"approval_id": approval_id})
            self.assertEqual(replay.status_code, 409)
            tool.assert_awaited_once()

    def test_one_click_approval_does_not_run_prohibited_analysis(self):
        session, approval_id, file_path = self.prepare_quick_analysis()
        unsafe = {"file_path": file_path, "checks": ["anomaly", "semantic_pii"], "allow_external_ai": True, "include_details": False}
        with patch("server.model_response", new=AsyncMock(return_value=self.proposed_analysis(unsafe))), patch(
            "server.mcp_request", new=AsyncMock()
        ) as tool:
            response = self.client.post("/api/approve-analysis", headers=self.headers, json={"approval_id": approval_id})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["quick_approval_fallback"])
        self.assertEqual(response.json()["pending"]["name"], "analyze_file")
        self.assertTrue(session.analysis_approval_id is None)
        tool.assert_not_called()

    def test_key_not_reused_for_different_endpoint(self):
        with patch("server.mcp_request", new=AsyncMock(return_value={"server_name": "Synthetic", "tools": [TOOL]})) as request:
            self.client.post("/api/connect", headers=self.headers, json={"endpoint": "https://example.test/mcp", "api_key": "synthetic-secret"})
            self.client.post("/api/connect", headers=self.headers, json={"endpoint": "https://another.test/mcp"})
            self.assertEqual(request.call_args.args[1], "")

    def test_call_validates_arguments_and_returns_structured_result(self):
        with patch("server.mcp_request", new=AsyncMock(return_value={"server_name": "Synthetic", "tools": [TOOL]})):
            self.client.post("/api/connect", headers=self.headers, json={"endpoint": "https://example.test/mcp"})
        with patch("server.mcp_request", new=AsyncMock(return_value={"structuredContent": {"passed": True}, "isError": False})) as request:
            bad = self.client.post("/api/call", headers=self.headers, json={"name": "validate_records", "arguments": {"records": {}}})
            self.assertEqual(bad.status_code, 400)
            request.assert_not_called()
            good = self.client.post("/api/call", headers=self.headers, json={"name": "validate_records", "arguments": {"records": [{"id": "A"}]}})
            self.assertEqual(good.status_code, 200)
            self.assertTrue(good.json()["result"]["structuredContent"]["passed"])

    def test_urls_and_disconnect(self):
        for endpoint in ("http://private.example/mcp", "https://user:secret@example.test/mcp", "file:///private", "https://example.test?key=secret"):
            self.assertEqual(self.client.post("/api/connect", headers=self.headers, json={"endpoint": endpoint}).status_code, 400)
        result = self.client.post("/api/disconnect", headers=self.headers)
        self.assertEqual(result.status_code, 200)
        self.assertFalse(self.client.get("/api/state").json()["connected"])

    def prepare_agent(self):
        with patch("server.mcp_request", new=AsyncMock(return_value={"server_name": "Synthetic", "tools": [TOOL]})):
            self.client.post("/api/connect", headers=self.headers, json={"endpoint": "https://example.test/mcp"})
        response = self.client.post("/api/model", headers=self.headers, json={
            "endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-model-secret",
            "deployment": "test-model", "consent": True,
        })
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("synthetic-model-secret", response.text)

    def proposed_call(self):
        output = {"type": "function_call", "name": "validate_records", "call_id": "call_1", "arguments": '{"records":[{"id":"A"}]}'}
        item = SimpleNamespace(**output, model_dump=lambda **kwargs: output)
        return SimpleNamespace(output=[item], output_text="")

    def test_agent_never_runs_tools_before_approval(self):
        self.prepare_agent()
        final = SimpleNamespace(output=[], output_text="The synthetic check passed.")
        with (
            patch("server.model_response", new=AsyncMock(side_effect=[self.proposed_call(), final])),
            patch("server.mcp_request", new=AsyncMock(return_value={"structuredContent": {"passed": True}})) as tool,
        ):
            proposed = self.client.post("/api/chat", headers=self.headers, json={"message": "Check the synthetic record"})
            self.assertEqual(proposed.status_code, 200)
            pending = proposed.json()["pending"]
            tool.assert_not_called()
            approved = self.client.post("/api/approve", headers=self.headers, json={"approval_id": pending["id"], "approved": True})
            self.assertEqual(approved.status_code, 200)
            tool.assert_awaited_once()
            self.assertIsNone(approved.json()["pending"])
            self.assertEqual(approved.json()["messages"][-1]["content"], "The synthetic check passed.")
            self.assertEqual(len(approved.json()["trace"]), 1)
            repeated = self.client.post("/api/approve", headers=self.headers, json={"approval_id": pending["id"], "approved": True})
            self.assertEqual(repeated.status_code, 409)

    def test_agent_denial_does_not_execute_tool(self):
        self.prepare_agent()
        with (
            patch("server.model_response", new=AsyncMock(side_effect=[self.proposed_call(), SimpleNamespace(output=[], output_text="Execution was denied.")])),
            patch("server.mcp_request", new=AsyncMock()) as tool,
        ):
            proposed = self.client.post("/api/chat", headers=self.headers, json={"message": "Check synthetic data"}).json()
            denied = self.client.post("/api/approve", headers=self.headers, json={"approval_id": proposed["pending"]["id"], "approved": False})
            self.assertEqual(denied.status_code, 200)
            tool.assert_not_called()
            self.assertFalse(denied.json()["trace"][0]["approved"])

    def test_model_consent_and_credentials_not_in_state(self):
        rejected = self.client.post("/api/model", headers=self.headers, json={"endpoint": "https://synthetic.openai.azure.com", "api_key": "secret", "deployment": "test"})
        self.assertEqual(rejected.status_code, 400)
        self.prepare_agent()
        self.assertNotIn("synthetic-model-secret", self.client.get("/api/state").text)

    def test_provider_failure_preserves_completed_tool_result(self):
        self.prepare_agent()
        with (
            patch("server.model_response", new=AsyncMock(side_effect=[self.proposed_call(), server.HTTPException(502, "Synthetic provider failure")])),
            patch("server.mcp_request", new=AsyncMock(return_value={"structuredContent": {"passed": True}})) as tool,
        ):
            pending = self.client.post("/api/chat", headers=self.headers, json={"message": "Check synthetic data"}).json()["pending"]
            result = self.client.post("/api/approve", headers=self.headers, json={"approval_id": pending["id"], "approved": True})
            self.assertEqual(result.status_code, 502)
            self.assertIsNone(result.json()["pending"])
            self.assertEqual(len(result.json()["trace"]), 1)
            tool.assert_awaited_once()


class ProviderTests(unittest.IsolatedAsyncioTestCase):
    def test_remediated_csv_is_stored_separately_from_model_result(self):
        session = server.BrowserSession()
        sensitive_csv = "id,email\nA,synthetic-private@example.test\n"
        result = {
            "structuredContent": {
                "source": "sample.csv", "mode": "redact", "total_cells_changed": 1,
                "remediation_summary": [], "remediated_csv": sensitive_csv,
            },
            "content": [{"type": "text", "text": sensitive_csv}],
            "isError": False,
        }
        safe_result, artifact = server.prepare_remediation_artifact(
            session, "remediate_file", {"include_data": True}, result,
        )
        self.assertIsNotNone(artifact)
        self.assertNotIn("synthetic-private@example.test", json.dumps(safe_result))
        self.assertEqual(session.artifacts[artifact["id"]]["content"], sensitive_csv)
        self.assertEqual(artifact["preview"], [["A", "synthetic-private@example.test"]])

    async def test_remediation_reply_links_to_pipeline_only_when_tool_is_unavailable(self):
        result = SimpleNamespace(output=[], output_text="I cannot remediate with the current enabled tools.")
        session = server.BrowserSession()
        session.messages = [{"role": "user", "content": "Please remediate the attached file."}]
        session.tools, session.active_tools = [TOOL], ["validate_records"]
        session.uploads = {"synthetic": {"file_path": "uploads/synthetic.csv", "filename": "synthetic.csv", "size": 18}}
        with patch.dict(os.environ, {"MCP_BROWSER_DEMO_URL": "https://demo.example.test/pipeline"}), patch(
            "server.model_response", new=AsyncMock(return_value=result)
        ):
            response = await server.advance_agent(session)
        self.assertEqual(response["messages"][-1]["remediation_url"], "https://demo.example.test/pipeline")
        self.assertIn("Remediation is not enabled", response["messages"][-1]["remediation_notice"])

        session.messages = [{"role": "user", "content": "Please remediate the attached file."}]
        session.active_tools = ["remediate_file"]
        with patch.dict(os.environ, {"MCP_BROWSER_DEMO_URL": "https://demo.example.test/pipeline"}), patch(
            "server.model_response", new=AsyncMock(return_value=result)
        ):
            response = await server.advance_agent(session)
        self.assertNotIn("remediation_url", response["messages"][-1])

    async def test_explicit_analysis_question_creates_action_only_for_single_attachment(self):
        question = "Do you approve this analysis call?"
        result = SimpleNamespace(output=[], output_text=question)
        session = server.BrowserSession()
        session.tools, session.active_tools = [ANALYZE_FILE_TOOL], ["analyze_file"]
        session.uploads = {"synthetic": {"file_path": "uploads/synthetic.csv", "filename": "synthetic.csv", "size": 18}}
        with patch("server.model_response", new=AsyncMock(return_value=result)):
            response = await server.advance_agent(session)
        self.assertTrue(response["messages"][-1]["analysis_approval_id"])

        session.uploads.clear()
        with patch("server.model_response", new=AsyncMock(return_value=result)):
            response = await server.advance_agent(session)
        self.assertNotIn("analysis_approval_id", response["messages"][-1])

    async def test_chat_progress_is_active_until_report_is_ready(self):
        session = server.BrowserSession()
        session.tools = [TOOL]
        session.model = {"endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-key", "deployment": "test-model", "api_version": "2025-04-01-preview"}
        waiting = asyncio.Event()
        release = asyncio.Event()

        async def delayed_response(_session):
            waiting.set()
            await release.wait()
            return SimpleNamespace(output=[], output_text="The synthetic report is ready.")

        with patch("server.model_response", side_effect=delayed_response):
            task = asyncio.create_task(server.chat(server.ChatRequest(message="Create a report."), session))
            await asyncio.wait_for(waiting.wait(), timeout=1)
            self.assertEqual(session.progress, {"active": True, "message": "Sending request to Azure OpenAI."})
            release.set()
            result = await task

        self.assertEqual(result["progress"], {"active": False, "message": "Report ready."})

    async def test_mcp_upload_contract_and_remote_reference_validation(self):
        upload_id = "b" * 32
        payload = b"id,value\nA,1\n"
        responses = [
            {"upload_id": upload_id, "file_path": f"uploads/{upload_id}.csv", "filename": "synthetic data.csv", "size": len(payload)},
            {"upload_id": upload_id, "file_path": "uploads/../outside.csv", "filename": "synthetic data.csv", "size": len(payload)},
        ]

        def handler(request):
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.url, "https://example.test/upload")
            self.assertEqual(request.headers["x-api-key"], "synthetic-mcp-key")
            self.assertEqual(request.headers["x-upload-filename"], "synthetic%20data.csv")
            self.assertEqual(request.headers["content-type"], "application/octet-stream")
            self.assertEqual(request.content, payload)
            return httpx.Response(200, json=responses.pop(0))

        transport = httpx.MockTransport(handler)
        original_client = httpx.AsyncClient

        def create_client(**kwargs):
            return original_client(transport=transport, **kwargs)

        with patch("server.httpx.AsyncClient", side_effect=create_client):
            result = await server.mcp_upload("https://example.test/mcp", "synthetic-mcp-key", "synthetic data.csv", payload)
            self.assertEqual(result["file_path"], f"uploads/{upload_id}.csv")
            with self.assertRaises(server.HTTPException) as error:
                await server.mcp_upload("https://example.test/mcp", "synthetic-mcp-key", "synthetic data.csv", payload)
        self.assertEqual(error.exception.status_code, 502)

    async def test_real_azure_sdk_request_contract_without_network(self):
        def handler(request):
            self.assertEqual(request.url.path, "/openai/responses")
            self.assertEqual(request.headers["api-key"], "synthetic-provider-key")
            body = json.loads(request.content)
            self.assertFalse(body["store"])
            self.assertFalse(body["parallel_tool_calls"])
            self.assertEqual(body["tools"][0]["name"], "validate_records")
            self.assertFalse(body["tools"][0]["strict"])
            self.assertIn("compact tables for check, status, and outcome", body["instructions"])
            self.assertIn("Never invent outcomes, metrics, or chart data", body["instructions"])
            return httpx.Response(200, json={
                "id": "resp_synthetic", "object": "response", "created_at": 1,
                "status": "completed", "model": "test-model", "output": [{
                    "id": "msg_synthetic", "type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": "Synthetic response.", "annotations": []}],
                }],
            })

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        session = server.BrowserSession()
        session.model = {"endpoint": "https://synthetic.openai.azure.com", "api_key": "synthetic-provider-key", "deployment": "test-model", "api_version": "2025-04-01-preview"}
        session.tools, session.active_tools = [TOOL], ["validate_records"]
        session.history = [{"role": "user", "content": "Check a synthetic record."}]
        provider = server.AsyncAzureOpenAI
        unused_clients = []

        def create_provider(**kwargs):
            unused_clients.append(kwargs.pop("http_client"))
            return provider(http_client=client, **kwargs)

        try:
            with patch("server.AsyncAzureOpenAI", side_effect=create_provider):
                response = await server.model_response(session)
        finally:
            for unused in unused_clients:
                await unused.aclose()
        self.assertEqual(response.output_text, "Synthetic response.")


if __name__ == "__main__":
    unittest.main()