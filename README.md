# PreIngestionPIITool

PreIngestionPIITool scans local files for potential PII and produces cloud-ready remediated outputs.

It combines:
- Regex rules for structured PII detection
- Microsoft Presidio NLP detection for free text
- Streamlit UI for multi-file upload, scan, review, and export
- FastAPI service for on-prem API integration (for example, Copilot Studio custom connectors)

## Features

- Multi-file upload (`csv`, `json`, `parquet`, `txt`, `xlsx`, `xls`)
- ZIP ingestion (scan many files from one archive)
- Risk and finding summaries
- Per-file status and findings tabs
- Cloud remediation strategies:
  - Redact
  - Mask keep last 4 (for compatible numeric patterns)
  - Hash tokenize (deterministic with salt)
- Strict fallback options to catch misses in narrative text
- Downloadable outputs:
  - `pii_findings.csv`
  - `scanner_results.json` / `pipeline_results.json`: complete PII, DQ, AI, remediation summaries, and errors for the selected checks
  - `scanner_summary.csv` / `pipeline_summary.csv`: one summary row per file, including DQ scores and failed-check counts
  - `cloud_ready_outputs.zip`
  - `remediation_report.csv` (inside ZIP)

Result reports can contain sensitive findings and sample values. Store and share them securely. Remediated data remains a separate download; the pipeline JSON does not include the remediated CSV payload.

## Project Files

- `app.py`: Streamlit front-end
- `api.py`: FastAPI service exposing scan endpoints
- `scanner.py`: core scan logic (regex + Presidio)
- `patterns.py`: regex patterns and mapping metadata
- `run_scan.py`: CLI-style local scan entry point

## Requirements

Install dependencies:

```powershell
pip install -r requirements.txt
```

If you see missing model/component errors from Presidio, install spaCy English model:

```powershell
python -m spacy download en_core_web_lg
```

If `en_core_web_lg` is not available in your environment, use:

```powershell
python -m spacy download en_core_web_sm
```

## Run Streamlit UI

```powershell
streamlit run .\app.py
```

Open the local URL shown in terminal (typically `http://localhost:8501`).

The pipeline page runs separately with `streamlit run demo_pipeline.py --server.port 8502`.
Set `PII_SCANNER_DEMO_URL` on the scanner page and `PII_SCANNER_APP_URL` on the pipeline page to show reciprocal sidebar links. For local use, set these to `http://localhost:8502` and `http://localhost:8501`, respectively. The OpenShift UI manifests configure the published HTTPS routes.

## Run API Service

```powershell
uvicorn api:app --host 0.0.0.0 --port 8000
```

OpenAPI docs:

- `http://localhost:8000/docs`
- `http://localhost:8000/openapi.json`

See [API_GUIDE.md](API_GUIDE.md) for the OpenShift Swagger URL, endpoint overview,
authentication guidance, and copy-ready Python examples.

Optional API key protection:

```powershell
$env:PII_SCANNER_API_KEY = "change-me"
uvicorn api:app --host 0.0.0.0 --port 8000
```

When `PII_SCANNER_API_KEY` is set, include header `x-api-key: <value>` in requests.

## MCP Tools

`dq_mcp.py` is a local stdio MCP server that calls the existing REST API. It exposes
all existing API operations, plus an inline-records version of file-based analysis.
It does not replace the Streamlit UI or expose UI-only ZIP ingestion and download
buttons. No LLM credentials are needed for baseline DQ, PII detection, remediation,
or local anomaly detection; AI checks use the API's existing model configuration.

For authenticated remote HTTP deployment and Copilot Studio setup, see
[OPENSHIFT_DEPLOY.md](OPENSHIFT_DEPLOY.md#remote-mcp-and-copilot-studio).

| Tool | Operation |
| --- | --- |
| `check_service_health` | API reachability (not scan authorization) |
| `validate_records` | Baseline DQ for inline JSON records |
| `validate_file` | Baseline DQ for an allowed local file |
| `scan_records` | Regex/Presidio PII detection on inline JSON records |
| `scan_text` | Regex/Presidio PII detection on inline text |
| `scan_file` | Regex/Presidio PII detection on an allowed local file |
| `analyze_file` | Selected anomaly and AI checks on an allowed local file |
| `analyze_records` | The same analysis using an in-memory JSON upload |
| `remediate_file` | Confirmed redaction, last-four masking, or hashing; source is unchanged |

Install the dependencies into the workspace virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Start the API in a separate terminal, bound to loopback for local testing:

```powershell
.\.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8000
```

The adapter defaults to `http://127.0.0.1:8000`. For another API, set
`PII_SCANNER_API_URL` in the adapter's environment. If the API requires a key, set
`PII_SCANNER_API_KEY` there too. The adapter does not load `.env` automatically.
Do not put secrets in committed configuration or tool arguments. Remote services
should use HTTPS; TLS verification stays enabled, with native certificate trust on Windows.

After upgrading, restart both the API and the MCP server to load the new tools and
salt-header support. Remote APIs must also be updated before MCP hash remediation
is used. An old API does not consume the new salt header; the adapter rejects hash
results unless the API acknowledges that header, instead of trusting its legacy default.

### Test With MCP Inspector

In the project directory, launch Inspector with the adapter command:

```powershell
npx @modelcontextprotocol/inspector .\.venv\Scripts\python.exe .\dq_mcp.py
```

Alternatively, choose stdio in Inspector, set Command to the absolute path of
`.venv/Scripts/python.exe`, and Arguments to the absolute path of `dq_mcp.py`.
Inspector launches the adapter; do not run the adapter separately or select the
REST API URL as an MCP endpoint. The REST API itself must already be running.

Connect, list tools, and call `check_service_health` with `{}`. Then call
`validate_records` with these synthetic arguments:

```json
{
  "records": [
    {"id": "A", "status": null},
    {"id": "A", "status": null}
  ]
}
```

Expect `passed: false`, with failures for duplicate `id` values and an empty
`status` column. For a passing example, use distinct IDs and non-null statuses.
Health only checks reachability, not authorization to validate records.
If Inspector shows a separate `records` input, paste only the array there, not
the outer `{"records": ...}` wrapper. Set `PII_SCANNER_API_KEY` in the Inspector
server environment when using a protected API; health can succeed without it.

For a file check, call `validate_file` with `{"file_path":"chinese-tea-dataset.json"}`.
The API loader extracts the nested `teas` array. File paths refer to the MCP
adapter's machine, not necessarily the API's machine. File contents are uploaded
directly, without sending all records through the LLM's tool arguments.

### Test With VS Code Copilot

The workspace `.vscode/mcp.json` registers `dq-validation`, using the Windows
workspace virtual environment. Use **MCP: List Servers** in the Command Palette
to start it, approve the server when prompted, and enable its tools in Copilot's
Agent chat. On other platforms, change the Python command to `.venv/bin/python`.
The default configuration targets the local API. Keep credentials out of it.
If using another endpoint or a protected API, provide its URL/key through the
server environment or VS Code's secure input configuration before starting it.

Example prompt: "Use the DQ validation tool to check two synthetic records with
id A and a null status in both rows. Explain the failed checks."

For broader testing: "Use validate_file on chinese-tea-dataset.json, then scan_file
on the same file. Explain DQ failures separately from potential PII findings. Do not
return raw samples, invoke cloud AI, or remediate data."

### Analysis And Remediation

For anomaly detection without a model-provider call:

```json
{"file_path":"warehouse_messy_data.csv","checks":["anomaly"]}
```

`analyze_file` and `analyze_records` accept any selection of `narrative`, `anomaly`,
`semantic_pii`, `regulatory`, `quasi_id`, `format_check`, `plausibility`, `consistency`,
`completeness`, and `auto_expectations`. All except `anomaly` require explicit
`allow_external_ai: true`, because profiles or samples may be sent to the API's
configured model provider. These calls may incur cost and take several minutes.
Summaries return check status, generic errors, finding columns/severity, and
auto-expectation counts. Set `include_details: true` only when authorized to put
narratives, examples, rule specifications, and outcomes into model context.
Always inspect `errors`, including `errors.auto_expectations`; HTTP 200 does not
mean that every requested check succeeded.

Remediation requires explicit approval:

```json
{"file_path":"sample_pii.csv","mode":"redact","confirmed":true,"include_data":false}
```

Available modes are `redact`, `mask_last4`, and `hash`. By default, only the change
summary is returned; `include_data: true` returns the remediated CSV as well. The
adapter never saves or overwrites source files. Remediated content can still contain
PII and must not be assumed anonymous or cloud-ready without review. Model-supplied
`confirmed` is a workflow guard, not authorization enforcement: retain host approval
for remediation and do not auto-approve sensitive tools.

Hash mode requires `PII_SCANNER_HASH_SALT` in the adapter's environment. Use a secret
store or password-style input, not tool arguments. The adapter uses the API's new
`X-Remediation-Salt` header, not a URL query parameter. Existing REST clients retain
their previous behavior; the API's legacy default salt is not used by MCP hash mode
when the updated API is running.

### Limits And Verification

- Inline records accept 1-500 nonempty records, at most 256 KiB encoded JSON. Inline text is limited to 100,000 characters and 256 KiB encoded JSON.
- File tools accept supported files up to 10 MiB within `PII_SCANNER_MCP_INPUT_DIR` (default: this project's `data` folder). Parent traversal, resolved symlinks outside that directory, and unsupported file types are rejected. Do not point this directory at folders containing unrelated sensitive files.
- Requests time out after 60 seconds (300 for analysis), with an overall HTTP-operation deadline five seconds longer. Host/proxy timeouts may be shorter; a timed-out analysis may still be running at the API, so avoid blindly retrying expensive calls.
- Baseline DQ responses expose counts, a `success_rate` from 0 to 1, and failed check names/columns, not raw failure details or samples. PII and analysis summaries also omit sample values unless detailed output is explicitly requested.
- Input records and returned column names enter the host/model context. Use synthetic data initially; these tools do not anonymize their inputs.
- Checks are the existing baseline rules, including empty columns, ID uniqueness, and selected field lengths. The baseline non-null threshold is only 1%, not a general completeness standard.
- A pass does not prove absence of PII, general data correctness, or regulatory compliance. Baseline validation does not invoke AI. PII scans may sample data or skip columns.
- File size limits apply before parsing, not to decompressed in-memory sizes; keep the API's resource limits and use trusted test inputs.

Run the adapter, real API integration, and MCP stdio tests with:

```powershell
.\.venv\Scripts\python.exe -m unittest test_dq_mcp -v
```

## API Endpoints

- `GET /health`
  - Returns service status.

- `POST /scan/records`
  - Request body:

```json
{
  "source_name": "customers.json",
  "records": [
    {"name": "John Smith", "email": "john@example.com", "phone": "6155551212"}
  ]
}
```

- `POST /scan/text`
  - Request body:

```json
{
  "source_name": "notes.txt",
  "column_name": "value",
  "text": "Patient Jane Doe called from 123 Main Street Nashville TN 37201"
}
```

- `POST /scan/file`
  - Multipart upload field: `file`
  - Supported extensions: `csv`, `json`, `parquet`, `txt`, `xlsx`, `xls`

Response for all scan endpoints:

```json
{
  "source": "customers.json",
  "stats": {
    "source": "customers.json",
    "columns_scanned": 3,
    "findings": 2
  },
  "findings": [
    {
      "source": "customers.json",
      "column": "email",
      "pattern": "email",
      "risk": "CRITICAL",
      "detection_source": "REGEX_RULE"
    }
  ]
}
```

## Quick API Smoke Test

Health check:

```powershell
curl http://localhost:8000/health
```

Records scan:

```powershell
curl -X POST "http://localhost:8000/scan/records" \
  -H "Content-Type: application/json" \
  -d '{"source_name":"sample.json","records":[{"name":"Jane Doe","email":"jane@example.com","ssn":"123-45-6789"}]}'
```

File scan:

```powershell
curl -X POST "http://localhost:8000/scan/file" \
  -F "file=@data/sample_pii.csv"
```

## RHEL Deployment (Recommended)

Use `gunicorn` with `uvicorn` workers behind your internal reverse proxy.

1. Create and activate Python environment.
2. Install dependencies:

```bash
pip install -r requirements.txt gunicorn
```

3. Start service:

```bash
PII_SCANNER_API_KEY='change-me' \
gunicorn -w 2 -k uvicorn.workers.UvicornWorker api:app --bind 0.0.0.0:8000
```

4. Put NGINX/Apache in front with TLS and IP allow-listing.
5. Configure your Copilot Studio connector to call this API and send the API key header.

### Minimal systemd unit example

```ini
[Unit]
Description=PII Scanner API
After=network.target

[Service]
User=piiapi
WorkingDirectory=/opt/pii_scanner
Environment=PII_SCANNER_API_KEY=change-me
ExecStart=/opt/pii_scanner/.venv/bin/gunicorn -w 2 -k uvicorn.workers.UvicornWorker api:app --bind 0.0.0.0:8000
Restart=always

[Install]
WantedBy=multi-user.target
```

## Typical Workflow

1. Upload files directly or upload ZIP archives.
2. Enable scan/remediation options.
3. Click **Scan**.
4. Review:
   - Risk summary
   - Top findings
   - Per-file scan status
   - Per-file findings tabs
5. Download:
   - Findings CSV
   - Cloud-ready ZIP outputs

## Remediation Options

### Strategy

- **Redact**: Replace detected values with `<PII_REDACT:TYPE>` style tokens.
- **Mask keep last 4**: Preserve only last 4 digits where applicable.
- **Hash tokenize**: Deterministic pseudonymization token using SHA-256 and your salt.

### Strict fallback controls

- **Missed names in narrative text**
- **Missed locations in narrative text**
- **Common PII patterns** (email, phone, SSN, card-like, account/routing contextual, EIN, IP)
- **Contextual date fallback** (DOB/birth context)

Use strict fallbacks for pre-cloud hardening, and review remediation report for precision.

## Output Artifacts

- `pii_findings.csv`: finding-level output from current scan.
- `cloud_ready_outputs.zip`:
  - remediated file per input (`*_cloud_ready.ext`)
  - `anonymization_manifest.json`
  - `remediation_report.csv` with row-level replacement counts by file/column/pattern.

## Notes

- All scanning/remediation runs locally unless you deploy the app elsewhere.
- Presidio/NLP detection may still have false positives/false negatives; strict fallback options improve recall in narrative text.

## Troubleshooting

### `streamlit run .\app.py` exits with code 1

Run dependency install first:

```powershell
pip install -r requirements.txt
```

Then run again:

```powershell
streamlit run .\app.py
```

### `gh` not found in PowerShell

Use full path (if GitHub CLI installed):

```powershell
& "C:\Program Files\GitHub CLI\gh.exe" --version
```

### Git identity warning on commit

Set identity once:

```powershell
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
```
