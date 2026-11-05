# MCP Workbench

A standalone local browser client for remote Streamable HTTP MCP servers. Includes
a tool console, an Azure OpenAI Responses API agent, and an inspectable call trace.
It does not import scanner code or change any OpenShift deployment.

## Setup

Requires Python 3.11+, Node.js/npm (for local icons), and access to the MCP server.
Open this directory as its own VS Code project, or use the included workspace file.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm.cmd install
.\.venv\Scripts\python.exe -m uvicorn server:app --host 127.0.0.1 --port 8765
```

Open http://127.0.0.1:8765. By default, the app has no login and should stay bound
to loopback. One worker is required because its sessions exist only in that
process's memory.

While developing inside the scanner workspace, its existing virtual environment
can also run this independent client:

```powershell
.\.venv\Scripts\python.exe -m uvicorn server:app --app-dir .\mcp_browser_client --host 127.0.0.1 --port 8765
```

## OpenShift Demo

`openshift/workbench-deployment.yaml` defines a separate, one-replica deployment
and HTTPS route. The hosted configuration requires HTTP Basic authentication,
pins the MCP URL, and reads the MCP key from OpenShift Secret
`pii-scanner-mcp-credentials`; the key is not sent to the browser. Create Secret
`pii-scanner-workbench-auth` with a strong `password` value through the OpenShift
Secrets UI. The shared login is username `demo` plus that password. Share it only
with the pilot testers through an approved channel.

Apply the template with the namespace and route hostname, then build the dedicated
client image from this directory and wait for the deployment rollout:

```powershell
oc process -f openshift/workbench-deployment.yaml -p NAMESPACE=<namespace> -p WORKBENCH_HOST=<route-hostname> | oc apply -f -
oc start-build pii-scanner-workbench --from-dir=.\mcp_browser_client --follow
oc rollout status deployment/pii-scanner-workbench --timeout=180s
```

The hosted UI still requires each tester to configure their Azure OpenAI
connection and approve data processing before Agent Chat makes model calls.
Changing the MCP key in `pii-scanner-mcp-credentials` and restarting both the MCP
and Workbench deployments invalidates old MCP access; it does not disable the
password-protected webpage. Changing the Workbench password blocks page access
after the Workbench deployment restarts.

When the server OS credential store is unavailable, testers may opt to remember
the Azure endpoint, deployment, and API version in that browser profile. The API
key is not written to browser storage; use an approved browser password manager
or enter it again after the Workbench session is lost. Browser-local settings are
cleared by unchecking the option and saving, or by clearing this site's browser data.

## Tool Console

The default URL points at the existing OpenShift MCP route. Open Connections,
enter the inbound MCP key from OpenShift Secret `pii-scanner-mcp-credentials`,
field `mcp-key`, and connect. This is not the upstream scanner API key.

Select a tool and review the complete arguments object. Use the synthetic
examples or edit the JSON. Boolean parameters also have checkboxes. Run the tool,
then inspect its schema, structured response, timing, and Call Trace. A DQ report
with `passed: false` is a data finding, not necessarily a transport error.

Remote file tools refer to files on the MCP server, not your workstation. The
browser client can attach one CSV, JSON, TXT, Parquet, Avro, XLS, or XLSX file
up to 10 MiB using the picker or by dropping it anywhere on the page. It uploads
the file to the authenticated `/upload` endpoint on the connected MCP server only
when you submit the chat message. Upload progress shows the actual browser
transfer percentage; model and MCP work report named stages without implying a
percentage. The agent receives a server-side file reference, not the file bytes,
and still requires approval for each analysis tool call. This requires the updated
`mcp_http.py` service; deploy the updated MCP application and manifest before
using browser uploads remotely. The current deployment also retains its sample
file for manual testing.

For files over 10 MiB, the workbench recommends exporting about 1,000 rows or
opening the OpenShift ingestion pipeline. The pipeline's Streamlit upload limit is
configured to 2,048 MiB and its container memory limit is 3 GiB; actual processing
headroom depends on format and data size. Large Avro sampling is enabled by default,
and when enabled the pipeline's remediation operation also applies only to the
sampled rows, not the complete source. Set `MCP_BROWSER_DEMO_URL` to change the
workbench's HTTPS pipeline link.

## Agent Chat

Open Connections > Azure OpenAI and enter your resource endpoint, deployment,
API version, and key. Standard Azure resource endpoints and the resource's
`/openai/responses` URL are accepted; the API version field controls the version.
The deployment must support the Responses API and function calling.

Approve the data-processing checkbox to enable chat. This authorizes sending your
messages, tool schemas, and approved tool results to that Azure OpenAI resource.
No provider calls are made when merely saving configuration. Use synthetic data
until the data path is approved for real records.

For an attached file, the unchecked-by-default scanner-AI option separately
controls whether DQ profiles or sample values may be sent to the scanner API's
configured model provider. With consent, a complete DQ request runs baseline
validation plus anomaly, narrative, format, plausibility, cross-column
consistency, completeness, and LLM-generated expectations. Without consent, the
agent runs baseline validation and local anomaly checks only and identifies the
report as incomplete. This does not enable semantic PII, regulatory, or
quasi-identifier checks, PII scans, or remediation. Tool approval remains
required.

The separate **Include detailed output** option sets `include_details=true` for
the attached-file analysis. Detailed results may include sensitive sample values,
narratives, and expectation outcomes sent back into the Azure conversation, so
the option is off by default and those calls always require ordinary tool approval.

If the agent explicitly asks, “Do you approve this analysis call?”, the one-time
Approve analysis and run action authorizes exactly one `analyze_file` call on the
single attachment, with local anomaly and the approved DQ check allowlist,
`include_details=false`, and scanner-provider AI permission. Any proposal outside
that contract stays pending for the ordinary tool-review button. Typed chat text
alone never approves a tool call.

Select enabled tools, send a request, and inspect each proposed call before
approving or denying it. The model cannot execute a tool without that approval.
Remediation is disabled in the agent's enabled-tool list by default. Review flags
for raw samples, external AI checks, and remediation before approving. The loop
allows at most six tool rounds per message; each approval is single-use.

Pipe-format tables in assistant messages render as aligned, horizontally scrollable
tables. Actual charts should use structured numeric tool results; the client does
not infer chart values from free-form assistant prose.

If a remediation request is made while `remediate_file` is not enabled, the reply
includes a direct link to the OpenShift ingestion pipeline's PII Remediation
option. The destination comes from `MCP_BROWSER_DEMO_URL` and is validated as
HTTPS before being rendered.

For MCP remediation, the approval card has a separate, unchecked option to return
the remediated CSV to this browser. When selected, the workbench offers a preview
and download; CSV contents are kept in the local session artifact store and
withheld from Azure conversation history. The output may still contain sensitive
values, so enable this only when needed. Artifacts are cleared when the session is
disconnected or the conversation is cleared.

Suggested first prompt:

> Validate these synthetic records: [{"id":"A","status":null},{"id":"A","status":null}]. Explain the failures, propose corrected records, and validate the correction. Do not modify files.

Provider and MCP failures are shown in the UI. A canceled browser request or
timeout does not guarantee remote processing stopped; avoid blindly retrying
remediation or expensive AI calls. This client doesn't bypass the remote API's
own model configuration, authorization, file sandbox, or consent checks.

## Security And Limits

- Credentials are sent to the loopback backend and held in server memory, never returned through the state API or written to browser storage. Password inputs are cleared on submission. The opt-in Remember controls use the operating-system credential store through `keyring` (Windows Credential Manager on Windows); insecure fallback backends are rejected. Restored Azure settings require fresh data-processing consent before provider calls. Disconnect removes saved MCP and Azure credentials; stopping the process clears session memory.
- No credentials are read automatically from the scanner project's environment file. A client-local `.env` may set `MCP_URL` for a different default endpoint; keys are entered through Connections.
- Windows uses the native certificate store through `truststore`, allowing approved enterprise CA certificates already installed on the workstation. TLS verification is never disabled. This does not solve connectivity for Microsoft-hosted Copilot Studio.
- Sessions use random HttpOnly/SameSite cookies, an Origin check, a per-session CSRF token, and Host validation. Treat the local machine and browser session as trusted; don't expose the port through a tunnel or reverse proxy.
- Tool output and chat text are rendered as text, not executable HTML. Scripts, icons, and styles are served locally; the browser doesn't contact the MCP or model provider directly.
- Sessions expire after eight hours; at most 32 are retained. MCP results are limited to 1 MiB. Tool results sent back to the model are truncated around 64 KiB when larger. Conversation and tool-round limits bound context growth.
- Uploaded files are stored in the MCP server's temporary upload directory, limited to 10 MiB each and 48 MiB total, and expire after one hour. Removing an attachment, clearing chat, or disconnecting requests immediate deletion. Expired files are also pruned when a new upload arrives.
- MCP initialization has a 15-second deadline, with an overall request deadline of 320 seconds for long analysis calls. Azure calls have a 95-second overall deadline and no automatic retries. UI timers show ongoing operations.
- Downloaded result and trace JSON can contain input records or sensitive findings. Handle exports accordingly. Do not put API keys into tool arguments, chat messages, or screenshots.

## Tests

From this project directory:

```powershell
.\.venv\Scripts\python.exe -m unittest test_server -v
```

From the parent workspace using its environment:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s mcp_browser_client -p test_server.py -v
```

Agent-loop tests use a mocked model provider, covering approval, denial, and replay
protection without sending credentials or incurring cloud-model costs. Real Azure
deployment compatibility must be verified after configuring your own model connection.