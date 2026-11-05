# Deploy FastAPI to OpenShift (First-Time Guide)

This project now includes a production container file (`Dockerfile`) for the FastAPI app in `api.py`.

## Remote MCP And Copilot Studio

Deployed on 2026-10-20 in namespace `48572-imoapi-xgd502np-ts` using build
`pii-scanner-api-38`. Endpoint:

`https://pii-scanner-mcp-48572-imoapi-xgd502np-ts.apps.osxgdch502np.southernco.com/mcp`

Verified through the HTTPS route: unauthenticated MCP requests return 401, all nine
tools are discoverable, synthetic DQ/PII/anomaly calls and all three remediation
modes succeed, and file path escapes are rejected. Live cloud-model checks and
Power Platform's network/certificate access are not yet verified. The inbound key
is in Secret `pii-scanner-mcp-credentials`, field `mcp-key`; retrieve it through
authorized secret-management interfaces, not chat or repository files.

`mcp_http.py` exposes the same nine tools over stateless Streamable HTTP at `/mcp`.
It runs as a separate lightweight deployment using the existing application image;
the scanner API and both Streamlit applications keep their existing endpoints.
Local `dq_mcp.py` stdio connections continue to work.

Build the current source into the dedicated `pii-scanner-api:mcp` image tag before
applying the MCP template. This tag is isolated from `:latest`, which triggers the
API and demo deployments. Exclude `.env*`, `.vscode`, `.venv`, `.git`, caches,
`node_modules`, and the oversized `data/part-m-00000.avro` from a binary build
upload. Do not upload the whole workspace unfiltered. The Dockerfile copies the
build context. The MCP deployment template and trigger both reference `:mcp`.

Create an OpenShift Secret named `pii-scanner-mcp-credentials` containing two
independently generated, high-entropy values: `mcp-key` (at least 32 characters)
and `hash-salt`. Keep both out of source, prompts, command output, and tool
arguments. The deployment reads the upstream API key from the existing
`pii-scanner-secret` Secret; the MCP key is a separate inbound credential.

Apply the parameterized template with your namespace and DNS hostname:

```powershell
oc process -f openshift/mcp-deployment.yaml -p NAMESPACE=<namespace> -p MCP_HOST=<mcp-route-hostname> | oc apply -f -
oc rollout status deployment/pii-scanner-api --timeout=300s
oc rollout status deployment/pii-scanner-mcp --timeout=180s
```

The template exposes HTTPS (HTTP redirects), enforces an explicit Host/Origin
allowlist, and uses a non-root, read-only root filesystem. `/health` is an
unauthenticated process probe; all MCP requests require `X-API-Key` containing
the MCP key. `Authorization: Bearer <mcp-key>` is also accepted for clients that
support static bearer credentials; this is not an OAuth implementation. Startup
fails if the MCP key is absent or shorter than 32 characters. Stateless JSON
responses avoid sticky-session requirements. The route timeout is 330 seconds,
but a client may impose a shorter timeout for long AI calls.

File tools use only `/mcp-input`, backed by the read-only
`pii-scanner-mcp-samples` ConfigMap with `synthetic.csv`. Local workstation paths
and other datasets baked into the image are not accessible through these tools.
For additional files, have an administrator mount an approved dataset volume;
do not broaden this directory to `/app` or expose credentials. Inline records
and text work without a file volume. File size and output-privacy controls still apply.

### Copilot Studio Pilot

1. Enable generative orchestration for the agent.
2. Open **Tools > Add a tool > New tool > Model Context Protocol**.
3. Enter a name/description and server URL `https://<mcp-route-hostname>/mcp`.
4. Choose **API key**, type **Header**, header name **X-API-Key** (not Query).
5. Create the connection and enter the `mcp-key` value directly in Copilot Studio.
   Authorized administrators can retrieve it through OpenShift's Secrets UI;
   do not paste it into agent chat, screenshots, or source files.
6. Add the tools and initially test only `check_service_health`, `validate_records`,
   and `scan_records` with synthetic values. For a file test use `synthetic.csv`.

The endpoint must be resolvable, reachable, and trusted from Power Platform, not
just a workstation on the enterprise network. Internal-only DNS, firewall rules,
private certificate authorities, or tenant data policies can block the connection.
Do not disable TLS verification or make the server anonymous to bypass those gates.

This shared-key setup is a controlled pilot, not enterprise identity governance.
Before broad production rollout, add an approved Entra ID/OAuth gateway or token
verification, per-user/tool authorization, auditing, key rotation, and tenant/DLP
review. Confirmation flags are not authorization. Preserve human approval for
remediation, raw-data responses, and external AI processing. Rotating the Secret
requires restarting the MCP deployment because its values are injected as environment variables.

Official onboarding and API-key configuration:
https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-add-existing-server-to-agent

## Option A (Recommended): OpenShift Web Console from Git

1. Push this repository to GitHub, GitLab, or your enterprise Git server.
2. In OpenShift, switch to **Developer** view.
3. Select **+Add** then **Import from Git**.
4. Paste your repository URL.
5. Build strategy:
   - Choose **Dockerfile** (OpenShift detects the `Dockerfile` in this repo).
6. App settings:
   - Name: `pii-scanner-api`
   - Target port: `8000`
   - Create route: enabled
7. Environment variable:
   - Add `PII_SCANNER_API_KEY` with your key value (or leave unset to disable API key auth).
8. Click **Create**.

OpenShift will build the image, deploy a pod, expose a route, and keep it running.

## Option B: CLI Flow (oc)

Prereq:
- Install `oc` CLI.
- Log in using your OpenShift cluster URL and token from the web console.

```powershell
oc login --token=<your-token> --server=<your-api-server>
oc project <your-project>
```

Create a secret for API key protection:

```powershell
oc create secret generic pii-scanner-secret --from-literal=api-key="change-me"
```

Start an app from Git and Dockerfile:

```powershell
oc new-app <your-git-repo-url> --name=pii-scanner-api --strategy=docker
oc expose service pii-scanner-api
```

Set container port and env var if needed:

```powershell
oc set env deployment/pii-scanner-api PII_SCANNER_API_KEY=change-me
oc set probe deployment/pii-scanner-api --readiness --get-url=http://:8000/health --initial-delay-seconds=10
oc set probe deployment/pii-scanner-api --liveness --get-url=http://:8000/health --initial-delay-seconds=30
```

Get public URL:

```powershell
oc get route pii-scanner-api
```

## Verify Deployment

Health check:

```powershell
curl https://<your-route>/health
```

If API key is enabled, include header `x-api-key` in client requests.

## Notes

- Use at least 1 Gi memory request for pandas + Presidio workloads.
- Scale replicas after initial validation:

```powershell
oc scale deployment/pii-scanner-api --replicas=2
```

- Trigger rebuild after code changes by pushing to your Git repo, then:

```powershell
oc start-build pii-scanner-api
```