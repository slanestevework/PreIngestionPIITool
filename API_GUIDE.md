# PII Scanner API Usage Guide

This guide covers the FastAPI service, including interactive Swagger testing,
authentication, request formats, and safe example calls.

## Service URLs

| Environment | API base URL | Interactive Swagger UI |
| --- | --- | --- |
| Local | `http://localhost:8000` | `http://localhost:8000/docs` |
| OpenShift deployment | `https://pii-scanner-api-48572-imoapi-xgd502np-ts.apps.osxgdch502np.southernco.com` | [Open Swagger UI](https://pii-scanner-api-48572-imoapi-xgd502np-ts.apps.osxgdch502np.southernco.com/docs) |

Swagger lists the available operations and provides example JSON bodies for
`/scan/records` and `/scan/text`. Select **Try it out**, edit the example if
needed, and select **Execute**. File operations use a file picker. For protected
operations, enter the `x-api-key` header value in that operation's parameters.

The API key is configured for the OpenShift deployment. Obtain it through an
authorized secret-management process; do not put it in source control, URLs, or
shared screenshots. Local runs do not require a key unless `PII_SCANNER_API_KEY`
is set.

## Operations

All file uploads use `multipart/form-data` with a field named `file`. Supported
extensions are `avro`, `csv`, `json`, `parquet`, `txt`, `xlsx`, and `xls`.

| Method and path | Purpose | Request | Response |
| --- | --- | --- | --- |
| `GET /health` | Check API availability; no API key required | None | `{"status":"ok"}` |
| `POST /scan/records` | Scan inline JSON records for PII | JSON: `records` (non-empty array), optional `source_name` | `source`, `stats`, and `findings` |
| `POST /scan/text` | Scan inline text for PII | JSON: non-empty `text`, optional `source_name` and `column_name` | `source`, `stats`, and `findings` |
| `POST /scan/file` | Scan an uploaded file for PII | Multipart file | `source`, `stats`, and `findings` |
| `POST /quality/validate` | Run baseline data-quality validation on records | Same JSON shape as `/scan/records` | Pass/fail summary and validation failures |
| `POST /quality/validate/file` | Run baseline data-quality validation on a file | Multipart file | Pass/fail summary and validation failures |
| `POST /quality/ai-analysis/file` | Run selected anomaly, semantic, regulatory, and other analyses | Multipart file plus optional query flags | `checks_run`, results, and per-check `errors` |
| `POST /remediate/file` | Scan and return a remediated CSV and summary | Multipart file plus optional query parameters | Remediation summary and `remediated_csv` |

## Python examples

Install the existing project requirements if needed. Set `PII_SCANNER_API_URL`
to the API base URL when using a non-local service. Set
`PII_SCANNER_API_KEY` in your environment when the service requires it.
Examples use reserved `example.com` / `example.net` addresses and fictional
555-01xx phone numbers; replace them only with data you are authorized to send.

### Scan inline records

```python
import os
import requests

base_url = os.getenv("PII_SCANNER_API_URL", "http://localhost:8000").rstrip("/")
api_key = os.getenv("PII_SCANNER_API_KEY")
headers = {"x-api-key": api_key} if api_key else {}

response = requests.post(
    f"{base_url}/scan/records",
    headers=headers,
    json={
        "source_name": "synthetic_customers.json",
        "records": [
            {
                "record_id": "A-1001",
                "contact_email": "alex.rivera@example.com",
                "contact_phone": "+1-202-555-0147",
            },
            {
                "record_id": "A-1002",
                "contact_email": "jordan.lee@example.net",
                "contact_phone": "+1-202-555-0198",
            },
        ],
    },
    timeout=120,
)
response.raise_for_status()
result = response.json()
print(result["stats"])
print("Findings:", len(result["findings"]))
```

Findings can include matched values. Avoid logging or sharing the full response
unless its contents are approved for that purpose.

### Scan text or upload a file

```python
# Scan text
text_response = requests.post(
    f"{base_url}/scan/text",
    headers=headers,
    json={
        "source_name": "synthetic_notes.txt",
        "column_name": "note",
        "text": (
            "Contact Alex Rivera at alex.rivera@example.com "
            "or +1-202-555-0147."
        ),
    },
    timeout=120,
)
text_response.raise_for_status()

# Upload a small synthetic CSV; requests builds the multipart body.
file_response = requests.post(
    f"{base_url}/scan/file",
    headers=headers,
    files={
        "file": (
            "synthetic_customers.csv",
            "record_id,contact_email\nA-1001,alex.rivera@example.com\n",
            "text/csv",
        )
    },
    timeout=120,
)
file_response.raise_for_status()
```

Do not set the multipart `Content-Type` header manually; the HTTP client must
add the boundary for the uploaded file.

### Validate data quality

```python
response = requests.post(
    f"{base_url}/quality/validate",
    headers=headers,
    json={
        "source_name": "synthetic_orders.json",
        "records": [
            {"order_id": "O-1001", "status": "ready", "amount": 25.50},
            {"order_id": "O-1002", "status": "shipped", "amount": 18.00},
        ],
    },
    timeout=120,
)
response.raise_for_status()
report = response.json()
print("Passed:", report["passed"])
print("Failures:", report["failed"])
```

Use `/quality/validate/file` instead when validating an uploaded supported file.

### Run file analysis

`/quality/ai-analysis/file` accepts boolean query parameters such as
`anomaly`, `narrative`, `semantic_pii`, `regulatory`, `quasi_id`, `format_check`,
`plausibility`, `consistency`, `completeness`, and `auto_expectations`.
For example, anomaly detection can be run on its own:

```python
with open("synthetic_customers.csv", "rb") as sample_file:
    response = requests.post(
        f"{base_url}/quality/ai-analysis/file",
        headers=headers,
        params={"anomaly": "true"},
        files={"file": sample_file},
        timeout=300,
    )
response.raise_for_status()
analysis = response.json()
print("Checks run:", analysis["checks_run"])
print("Errors:", analysis["errors"])
```

Some analysis options use the configured AI provider and can send data to that
provider, incur cost, or take several minutes. Only enable them for data and
purposes approved by your organization. A successful HTTP response can still
contain per-check failures in `errors`; review both `checks_run` and `errors`.

### Remediate a file

```python
with open("synthetic_customers.csv", "rb") as sample_file:
    response = requests.post(
        f"{base_url}/remediate/file",
        headers=headers,
        params={"mode": "redact", "include_review": "true"},
        files={"file": sample_file},
        timeout=300,
    )
response.raise_for_status()
result = response.json()
print("Cells changed:", result["total_cells_changed"])
```

Available modes are `redact`, `mask_last4`, and `hash`. Hashing should use a
secret, stable salt supplied in the `x-remediation-salt` header; do not send a
salt in a query string. When that header is accepted, the API returns
`X-Remediation-Salt-Accepted: true`. Remediation returns CSV content in the
response and does not overwrite the source file. Review the result before
storing or using it; remediation does not guarantee that all PII is removed.
Keep human approval in place for remediation.

## Common errors and safe use

- `400 Bad Request`: empty uploads/requests, unsupported file extension, or an
  invalid remediation mode.
- `401 Unauthorized`: the API key is missing or incorrect.
- `422 Unprocessable Entity`: the JSON body or query parameters do not match
  the endpoint schema; Swagger shows the expected input shape.
- `200 OK` from analysis does not mean every requested check succeeded; inspect
  the response's `errors` field.

Send only data you are authorized to process. Use HTTPS for remote services,
protect API keys and returned findings, and avoid sending production data to
Swagger's **Try it out** unless approved.
