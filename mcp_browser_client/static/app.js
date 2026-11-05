"use strict";
const $ = selector => document.querySelector(selector);
let state = {tools: [], messages: [], trace: [], uploads: [], connected: false, model_configured: false};
let selected = null;
let csrf = "";
let working = false;
let progressLabel = "";
let progressValue = null;
let progressStarted = 0;
let pendingFile = null;
let attachedFile = null;
let artifactApprovalId = "";
let returnRemediatedCsv = false;
let resultValue = null;
let manualTrace = [];
let showingSchema = false;
const enabled = new Set();
const AZURE_SETTINGS_STORAGE_KEY = "mcp-workbench.azure-settings.v1";
const icons = () => window.lucide?.createIcons();
const pretty = value => JSON.stringify(value, null, 2);
const node = (tag, className, text) => {const element = document.createElement(tag); if (className) element.className = className; if (text !== undefined) element.textContent = text; return element;};
const icon = name => {const element = node("i"); element.dataset.lucide = name; return element;};
function readAzureSettings() {
  try {
    const settings = JSON.parse(localStorage.getItem(AZURE_SETTINGS_STORAGE_KEY) || "null");
    if (settings && typeof settings.endpoint === "string" && typeof settings.deployment === "string" && typeof settings.api_version === "string") return settings;
  } catch {}
  return {};
}
function writeAzureSettings(settings) {
  try {localStorage.setItem(AZURE_SETTINGS_STORAGE_KEY, JSON.stringify(settings)); return true;}
  catch {return false;}
}
function clearAzureSettings() {
  try {localStorage.removeItem(AZURE_SETTINGS_STORAGE_KEY);} catch {}
}
function notify(message, success = false) {const element = $("#notice"); element.classList.remove("hidden"); element.classList.toggle("success", success); element.querySelector("span").textContent = message;}
function promptLargeFile() {if (!$("#large-file-dialog").open) $("#large-file-dialog").showModal();}
async function api(path, body, method) {
  const verb = method || (body === undefined ? "GET" : "POST");
  const response = await fetch(path, {method: verb, headers: body === undefined ? {} : {"Content-Type": "application/json", "X-CSRF-Token": csrf}, body: body === undefined ? undefined : JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) {if (data.messages) {Object.assign(state, {messages:data.messages, pending:data.pending, trace:data.trace}); renderChat();} throw new Error(data.detail || "Request failed.");}
  return data;
}
function showProgress(message, percentage = null) {
  progressLabel = message; progressValue = percentage;
  if (!working) return;
  const elapsed = Math.floor((Date.now() - progressStarted) / 1000);
  $("#activity").textContent = `${message} · ${elapsed}s`;
  const bar = $("#activity-progress"); bar.classList.remove("hidden");
  if (percentage === null) bar.removeAttribute("value"); else bar.value = percentage;
}
function uploadFile(file, onProgress) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", "/api/upload");
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.setRequestHeader("X-CSRF-Token", csrf);
    request.setRequestHeader("X-File-Name", encodeURIComponent(file.name));
    request.upload.onprogress = event => {
      if (event.lengthComputable) onProgress(Math.round(event.loaded * 100 / event.total));
    };
    request.onload = () => {
      let data;
      try {data = JSON.parse(request.responseText);} catch {reject(new Error("File upload returned an invalid response.")); return;}
      if (request.status < 200 || request.status >= 300) {reject(new Error(data.detail || "File upload failed.")); return;}
      resolve(data.upload);
    };
    request.onerror = () => reject(new Error("File upload could not reach the workbench."));
    request.onabort = () => reject(new Error("File upload was canceled."));
    request.send(file);
  });
}
async function busy(label, task) {
  if (working) return;
  working = true; progressStarted = Date.now(); showProgress(label); updateButtons();
  const paint = () => showProgress(progressLabel || label, progressValue);
  const poll = async () => {
    try {
      const response = await fetch("/api/state", {cache: "no-store"});
      if (!response.ok) return;
      const snapshot = await response.json();
      if (snapshot.progress?.active && snapshot.progress.message) showProgress(snapshot.progress.message);
    } catch {}
  };
  const timer = setInterval(paint, 1000); const pollTimer = setInterval(poll, 700); poll();
  try {await task();} catch (error) {notify(error.message); if ($("#settings-dialog").open) {$("#settings-error").textContent = error.message; $("#settings-error").classList.remove("hidden");}}
  finally {clearInterval(timer); clearInterval(pollTimer); working = false; progressLabel = ""; progressValue = null; $("#activity").textContent = ""; $("#activity-progress").classList.add("hidden"); $("#activity-progress").removeAttribute("value"); updateButtons();}
}
function updateButtons() {
  $("#run-tool").disabled = working || !selected || !state.connected;
  $("#refresh-tools").disabled = working || !state.connected;
  $("#send-message").disabled = working || !state.connected || !state.model_configured || Boolean(state.pending);
  ["#approve-call", "#deny-call", "#connect-submit", "#disconnect", "#clear-chat"].forEach(selector => $(selector).disabled = working);
  $("#chat-input").disabled = Boolean(state.pending);
  $("#file-input").disabled = working || !state.connected || Boolean(state.pending) || Boolean(attachedFile);
  $("#remove-attachment").disabled = working || Boolean(state.pending);
  const csvOption = $("#include-remediated-csv"); if (csvOption) csvOption.disabled = working;
  document.querySelectorAll(".analysis-approval-button").forEach(button => button.disabled = working || Boolean(state.pending));
}
function view(name) {
  document.querySelectorAll(".view").forEach(element => element.classList.toggle("hidden", element.id !== `view-${name}`));
  document.querySelectorAll(".nav-item").forEach(element => element.classList.toggle("active", element.dataset.view === name));
}
function openSettings(tab = "mcp") {
  $("#settings-error").classList.add("hidden");
  $("#connection-form").classList.toggle("hidden", tab !== "mcp");
  $("#model-form").classList.toggle("hidden", tab !== "model");
  $("#mcp-settings-tab").classList.toggle("active", tab === "mcp");
  $("#model-settings-tab").classList.toggle("active", tab === "model");
  if (!$("#settings-dialog").open) $("#settings-dialog").showModal();
}
function connectionState() {
  const managedMcp = Boolean(state.mcp_key_managed);
  $("#server-url").disabled = managedMcp;
  $("#mcp-key-setting").classList.toggle("hidden", managedMcp);
  $("#mcp-remember-setting").classList.toggle("hidden", managedMcp);
  $("#connection-dot").classList.toggle("connected", state.connected);
  $("#server-name").textContent = state.connected ? state.server_name : "No connection";
  $("#connect-open span").textContent = state.connected ? "Connection" : "Connect";
  $("#endpoint-status").textContent = state.connected ? state.endpoint : "DISCONNECTED";
  $("#tool-count").textContent = String(state.tools.length);
  $("#model-label").textContent = state.model_configured ? state.deployment : "MODEL NOT CONFIGURED";
  $("#chat-status").textContent = state.model_configured ? state.deployment : "Model not configured";
  updateButtons();
}
function renderAttachment() {
  const item = attachedFile || (pendingFile && {filename: pendingFile.name, size: pendingFile.size, pending: true});
  $("#attachment-name").textContent = item ? `${item.filename} · ${(item.size / (1024 * 1024)).toFixed(2)} MiB${item.pending ? " · ready to upload" : " · uploaded to MCP"}` : "";
  $("#attachment-name").classList.toggle("hidden", !item);
  $("#remove-attachment").classList.toggle("hidden", !item);
  $("#external-ai-option").classList.toggle("hidden", !item);
  $("#include-details-option").classList.toggle("hidden", !item);
  if (!item) {$("#external-ai-consent").checked = false; $("#include-details-consent").checked = false;}
  updateButtons(); icons();
}
function toolIcon(name) {if (name.includes("health")) return "activity"; if (name.includes("remediate")) return "shield-check"; if (name.includes("analyze")) return "chart-no-axes-combined"; if (name.includes("scan")) return "scan-line"; return "list-checks";}
function renderTools() {
  const list = $("#tool-list"); list.replaceChildren();
  const query = $("#tool-search").value.toLowerCase();
  state.tools.filter(tool => tool.name.toLowerCase().includes(query)).forEach(tool => {
    const button = node("button", `tool-item${selected?.name === tool.name ? " selected" : ""}`);
    button.append(icon(toolIcon(tool.name)), node("span", "", tool.name)); button.onclick = () => selectTool(tool); list.append(button);
  });
  if (!state.tools.length) list.append(node("div", "tool-description", "No tools"));
  const checkboxes = $("#enabled-tools"); checkboxes.replaceChildren();
  state.tools.forEach(tool => {
    const label = node("label", "enabled-tool"); const checkbox = node("input"); checkbox.type = "checkbox"; checkbox.checked = enabled.has(tool.name);
    checkbox.onchange = () => {if (checkbox.checked) enabled.add(tool.name); else enabled.delete(tool.name); $("#enabled-count").textContent = String(enabled.size);};
    label.append(checkbox, node("span", "", tool.name)); checkboxes.append(label);
  });
  $("#enabled-count").textContent = String(enabled.size); icons();
}
function example(tool, mode = "default") {
  const properties = tool.inputSchema.properties || {}; const args = {};
  if (properties.records) args.records = mode === "issues" ? [{id: "A", status: null}, {id: "A", status: null}] : [{id: "A", status: "ready"}, {id: "B", status: "ready"}];
  if (properties.file_path) args.file_path = "synthetic.csv";
  if (properties.text) args.text = "Synthetic contact: example@example.test";
  if (properties.checks) args.checks = ["anomaly"];
  if (properties.mode) args.mode = "redact";
  Object.entries(properties).forEach(([key, schema]) => {if (schema.type === "boolean") args[key] = false;});
  return args;
}
function selectTool(tool) {
  selected = tool; $("#selected-name").textContent = tool.name;
  $("#tool-kind").textContent = tool.annotations?.readOnlyHint === false ? "ACTION" : "READ ONLY";
  $("#tool-description").textContent = tool.description || "";
  $("#arguments").value = pretty(example(tool)); $("#example-select").value = "default";
  renderToggles(); renderTools(); updateButtons(); if (showingSchema) renderResult();
}
const labels = {include_details: "Detailed output", include_data: "Include CSV", confirmed: "Confirm remediation", allow_external_ai: "Allow external AI", include_review: "Include review"};
function renderToggles() {
  const container = $("#argument-toggles"); container.replaceChildren(); if (!selected) return;
  let values = {}; try {values = JSON.parse($("#arguments").value);} catch {}
  Object.entries(selected.inputSchema.properties || {}).filter(([, schema]) => schema.type === "boolean").forEach(([key]) => {
    const label = node("label"); const checkbox = node("input"); checkbox.type = "checkbox"; checkbox.checked = values[key] === true; checkbox.dataset.argument = key;
    checkbox.onchange = () => {try {const args = readArguments(); args[key] = checkbox.checked; $("#arguments").value = pretty(args);} catch (error) {notify(error.message); checkbox.checked = false;}};
    label.append(checkbox, document.createTextNode(labels[key] || key)); container.append(label);
  });
}
function readArguments() {let args; try {args = JSON.parse($("#arguments").value);} catch {throw new Error("Arguments must be valid JSON.");} if (!args || Array.isArray(args) || typeof args !== "object") throw new Error("Enter the complete arguments object, not an array."); return args;}
function renderResult() {
  $("#result-tab").classList.toggle("active", !showingSchema); $("#schema-tab").classList.toggle("active", showingSchema);
  $("#result-tab").setAttribute("aria-selected", String(!showingSchema)); $("#schema-tab").setAttribute("aria-selected", String(showingSchema));
  const value = showingSchema ? selected?.inputSchema : resultValue?.structuredContent || resultValue;
  $("#result-empty").classList.toggle("hidden", value != null); $("#result-output").classList.toggle("hidden", value == null);
  $("#result-output").textContent = value == null ? "" : pretty(value);
  const metrics = $("#result-metrics"); metrics.replaceChildren(); metrics.classList.add("hidden");
  renderArtifacts($("#artifact-results"), state.artifacts);
  const report = resultValue?.structuredContent;
  if (!showingSchema && report && typeof report.evaluated === "number") {
    [["Evaluated", report.evaluated, ""], ["Passed", report.successful, "pass"], ["Failed", report.failed, report.failed ? "fail" : ""], ["Success rate", `${Math.round(report.success_rate * 100)}%`, ""]].forEach(([label, value, kind]) => {
      const metric = node("div", `metric ${kind}`); metric.append(node("strong", "", String(value)), node("span", "", label)); metrics.append(metric);
    }); metrics.classList.remove("hidden");
  }
}
async function runTool() {
  if (!selected) return;
  let argumentsValue; try {argumentsValue = readArguments();} catch (error) {notify(error.message); return;}
  await busy("Running", async () => {
    $("#notice").classList.add("hidden"); const name = selected.name;
    const data = await api("/api/call", {name, arguments: argumentsValue}); resultValue = data.result; state.artifacts = data.artifacts || state.artifacts || []; showingSchema = false;
    $("#elapsed").textContent = `${data.elapsed_ms} ms`;
    manualTrace.push({name, arguments: argumentsValue, result: data.result, approved: true, elapsed_ms: data.elapsed_ms, source: "Console"});
    renderResult(); renderTrace();
    if (data.result.isError) notify("The MCP server returned a tool error. See Result.");
  });
}
function empty(container, name, label) {const element = node("div", "empty-state"); element.append(icon(name), node("span", "", label)); container.append(element);}
function renderArtifacts(container, artifacts) {
  container.replaceChildren();
  (artifacts || []).forEach(artifact => {
    const card = node("section", "artifact-card");
    card.append(node("h3", "", artifact.filename), node("p", "artifact-warning", `${artifact.row_count.toLocaleString()} row(s), ${artifact.size.toLocaleString()} bytes. This output may still contain sensitive values and was not sent to Azure OpenAI.`));
    const link = node("a", "button primary artifact-download", "Download remediated CSV");
    link.href = `/api/artifacts/${encodeURIComponent(artifact.id)}`; link.download = artifact.filename;
    card.append(link);
    if (artifact.columns?.length) {
      const wrapper = node("div", "message-table-wrap artifact-preview"); const table = node("table", "message-table");
      const header = node("tr"); artifact.columns.forEach(column => header.append(node("th", "", column)));
      const head = node("thead"); head.append(header); table.append(head);
      const body = node("tbody");
      (artifact.preview || []).forEach(values => {const row = node("tr"); artifact.columns.forEach((_, index) => row.append(node("td", "", values[index] || ""))); body.append(row);});
      table.append(body); wrapper.append(table); card.append(wrapper);
      if (artifact.has_more) card.append(node("p", "artifact-preview-note", "Preview shows the first 10 rows; download the CSV for the complete result."));
    }
    container.append(card);
  });
}
function tableCells(line) {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split(/(?<!\\)\|/).map(cell => cell.replace(/\\\|/g, "|").trim());
}
function isTableDivider(line) {return line.includes("|") && tableCells(line).every(cell => /^:?-{3,}:?$/.test(cell));}
function appendInlineContent(container, content) {
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g;
  let cursor = 0;
  for (const match of content.matchAll(pattern)) {
    if (match.index > cursor) container.append(document.createTextNode(content.slice(cursor, match.index)));
    const token = match[0];
    if (token.startsWith("**")) container.append(node("strong", "", token.slice(2, -2)));
    else if (token.startsWith("`")) container.append(node("code", "message-inline-code", token.slice(1, -1)));
    else container.append(node("em", "", token.slice(1, -1)));
    cursor = match.index + token.length;
  }
  if (cursor < content.length) container.append(document.createTextNode(content.slice(cursor)));
}
function appendMessageContent(container, content) {
  const lines = String(content || "").split(/\r?\n/); let textLines = [];
  const flushText = () => {
    if (textLines.length) {
      const paragraph = node("p", "message-paragraph");
      appendInlineContent(paragraph, textLines.join(" "));
      container.append(paragraph);
    }
    textLines = [];
  };
  for (let index = 0; index < lines.length;) {
    if (index + 1 < lines.length && lines[index].includes("|") && isTableDivider(lines[index + 1])) {
      flushText();
      const headers = tableCells(lines[index]);
      const wrapper = node("div", "message-table-wrap"); const table = node("table", "message-table");
      const thead = node("thead"); const headerRow = node("tr");
      headers.forEach((value, column) => {
        const cell = node("th", "", value); cell.scope = "col";
        cell.style.textAlign = "left";
        headerRow.append(cell);
      });
      thead.append(headerRow); table.append(thead); const tbody = node("tbody"); index += 2;
      while (index < lines.length && lines[index].includes("|")) {
        const values = tableCells(lines[index]);
        if (values.every(value => /^:?-{3,}:?$/.test(value))) {index += 1; continue;}
        const row = node("tr");
        headers.forEach((_, column) => row.append(node("td", "", values[column] || "")));
        tbody.append(row); index += 1;
      }
      table.append(tbody); wrapper.append(table); container.append(wrapper);
      while (index < lines.length && !lines[index].trim()) index += 1;
    } else if (/^#{1,3}\s+/.test(lines[index])) {
      flushText();
      const heading = lines[index].match(/^(#{1,3})\s+(.+)$/);
      const level = Math.min(heading[1].length + 1, 4);
      const element = node(`h${level}`, `message-heading level-${level - 1}`);
      appendInlineContent(element, heading[2]);
      container.append(element);
      index += 1;
    } else if (/^\s*[-*]\s+/.test(lines[index]) || /^\s*\d+\.\s+/.test(lines[index])) {
      flushText();
      const ordered = /^\s*\d+\.\s+/.test(lines[index]);
      const list = node(ordered ? "ol" : "ul", "message-list");
      const itemPattern = ordered ? /^\s*\d+\.\s+(.+)$/ : /^\s*[-*]\s+(.+)$/;
      while (index < lines.length && itemPattern.test(lines[index])) {
        const item = node("li");
        appendInlineContent(item, lines[index].match(itemPattern)[1]);
        list.append(item);
        index += 1;
      }
      container.append(list);
    } else {
      if (!lines[index].trim()) flushText();
      else textLines.push(lines[index]);
      index += 1;
    }
  }
  flushText();
}
function renderChat() {
  const messages = $("#messages"); messages.replaceChildren();
  if (!state.messages.length) empty(messages, "messages-square", "No messages");
  state.messages.forEach(message => {
    const element = node("article", `message ${message.role}`);
    const body = node("div", "message-body"); appendMessageContent(body, message.content);
    element.append(node("div", "message-author", message.role === "user" ? "You" : "Analyst"), body);
    if (message.remediation_url && message.remediation_url === state.demo_url) {
      const action = node("div", "remediation-link-card");
      action.append(node("p", "", message.remediation_notice || "Use the OpenShift ingestion pipeline for file remediation."));
      const link = node("a", "button secondary remediation-link");
      link.href = message.remediation_url; link.target = "_blank"; link.rel = "noopener noreferrer";
      link.append(icon("external-link"), document.createTextNode("Open OpenShift remediation tool"));
      action.append(link, node("a", "remediation-url", message.remediation_url));
      element.append(action);
    }
    if (message.analysis_approval_id) {
      const action = node("div", "analysis-approval");
      const button = node("button", "button primary analysis-approval-button"); button.type = "button";
      button.append(icon("shield-check"), document.createTextNode("Approve analysis and run"));
      button.onclick = () => approveAnalysis(message.analysis_approval_id);
      action.append(button, node("p", "analysis-approval-note", "Authorizes one analyze_file call and sending profiles or samples to the scanner model provider. The call is limited to the listed DQ checks with no raw details; other tools still need approval."));
      element.append(action);
    }
    messages.append(element);
  });
  renderArtifacts($("#chat-artifact-results"), state.artifacts);
  $("#approval").classList.toggle("hidden", !state.pending);
  const approvalOptions = $("#approval-options"); approvalOptions.replaceChildren();
  if (state.pending) {
    $("#approval-name").textContent = state.pending.name;
    const shownArguments = {...state.pending.arguments};
    if (state.pending.name === "remediate_file") {
      if (artifactApprovalId !== state.pending.id) {artifactApprovalId = state.pending.id; returnRemediatedCsv = false;}
      shownArguments.include_data = returnRemediatedCsv;
      const label = node("label", "consent approval-output-option"); const checkbox = node("input"); checkbox.type = "checkbox"; checkbox.id = "include-remediated-csv"; checkbox.checked = returnRemediatedCsv;
      checkbox.onchange = () => {returnRemediatedCsv = checkbox.checked; shownArguments.include_data = returnRemediatedCsv; $("#approval-arguments").textContent = pretty(shownArguments);};
      label.append(checkbox, node("span", "", "Return the remediated CSV to this browser (sensitive output; not sent to Azure).")); approvalOptions.append(label);
    } else {artifactApprovalId = ""; returnRemediatedCsv = false;}
    $("#approval-arguments").textContent = pretty(shownArguments);
    const flags = $("#approval-flags"); flags.replaceChildren();
    ["allow_external_ai", "include_details", "include_data", "confirmed"].filter(key => state.pending.arguments[key] && !(key === "include_data" && state.pending.name === "remediate_file")).forEach(key => flags.append(node("span", "", labels[key])));
  } else {artifactApprovalId = ""; returnRemediatedCsv = false;}
  messages.scrollTop = messages.scrollHeight; renderTrace(); updateButtons(); icons();
}
function allTrace() {return [...manualTrace, ...(state.trace || []).map(entry => ({...entry, source: "Agent"}))];}
function renderTrace() {
  const trace = allTrace(); $("#trace-count").textContent = String(trace.length); const list = $("#trace-list"); list.replaceChildren();
  if (!trace.length) empty(list, "workflow", "No calls");
  [...trace].reverse().forEach(entry => {
    const details = node("details", "trace-entry"); const summary = node("summary");
    const failed = !entry.approved || entry.result?.isError; const status = icon(failed ? "circle-alert" : "circle-check"); if (failed) status.classList.add("bad");
    summary.append(status, node("strong", "", entry.name), node("span", "tag", entry.source), node("time", "", `${entry.elapsed_ms} ms`));
    details.append(summary, node("pre", "", pretty({arguments: entry.arguments, result: entry.result}))); list.append(details);
  }); icons();
}
function download(value, filename) {if (value == null) return; const url = URL.createObjectURL(new Blob([pretty(value)], {type: "application/json"})); const link = node("a"); link.href = url; link.download = filename; link.click(); URL.revokeObjectURL(url);}
document.querySelectorAll(".nav-item").forEach(button => button.onclick = () => view(button.dataset.view));
$("#settings-open").onclick = () => openSettings(); $("#connect-open").onclick = () => openSettings(); $("#model-open").onclick = () => openSettings("model");
$("#settings-close").onclick = () => $("#settings-dialog").close(); $("#mcp-settings-tab").onclick = () => openSettings("mcp"); $("#model-settings-tab").onclick = () => openSettings("model");
$("#notice button").onclick = () => $("#notice").classList.add("hidden");
$("#tool-search").oninput = renderTools; $("#run-tool").onclick = runTool;
$("#arguments").oninput = () => {try {readArguments(); $("#json-status").textContent = "VALID JSON";} catch {$("#json-status").textContent = "INVALID JSON";}};
$("#arguments").onchange = renderToggles;
$("#format-json").onclick = () => {try {$("#arguments").value = pretty(readArguments()); renderToggles();} catch (error) {notify(error.message);}};
$("#example-select").onchange = event => {if (selected) {$("#arguments").value = pretty(example(selected, event.target.value)); renderToggles();}};
$("#result-tab").onclick = () => {showingSchema = false; renderResult();}; $("#schema-tab").onclick = () => {showingSchema = true; renderResult();};
$("#copy-result").onclick = async () => {try {await navigator.clipboard.writeText($("#result-output").textContent); notify("Result copied.", true);} catch {notify("Clipboard access is unavailable.");}};
$("#download-result").onclick = () => download(resultValue, "mcp-result.json"); $("#export-trace").onclick = () => download(allTrace(), "mcp-trace.json");
$("#connection-form").onsubmit = event => {event.preventDefault(); busy("Connecting", async () => {
  const endpoint = $("#server-url").value.trim(); const key = state.mcp_key_managed ? "" : $("#mcp-key").value; const remember = !state.mcp_key_managed && $("#mcp-remember").checked; $("#mcp-key").value = "";
  const data = await api("/api/connect", {endpoint, api_key: key, remember}); state = {...state, ...data, endpoint, connected: true, messages: [], trace: [], pending: null, uploads: [], artifacts: []};
  manualTrace = []; resultValue = null; enabled.clear(); state.tools.filter(tool => tool.annotations?.readOnlyHint !== false).forEach(tool => enabled.add(tool.name));
  attachedFile = null; pendingFile = null; renderAttachment(); connectionState(); renderTools(); renderChat(); if (state.tools.length) selectTool(state.tools[0]); renderResult(); $("#settings-dialog").close(); $("#notice").classList.add("hidden");
  if (data.remember_error) notify(data.remember_error); else if (data.cleanup_warning) notify("An old MCP upload could not be removed immediately; the server will expire it automatically.");
});};
$("#refresh-tools").onclick = () => busy("Refreshing", async () => {const data = await api("/api/connect", {endpoint: state.endpoint, remember: !state.mcp_key_managed && $("#mcp-remember").checked}); state = {...state, ...data, messages: [], trace: [], pending: null, uploads: [], artifacts: []}; attachedFile = null; pendingFile = null; renderAttachment(); connectionState(); renderTools(); renderChat(); if (state.tools.length) selectTool(state.tools.find(tool => tool.name === selected?.name) || state.tools[0]);});
$("#disconnect").onclick = () => busy("Disconnecting", async () => {const data = await api("/api/disconnect", {}); state = {...state, connected: false, tools: [], model_configured: false, deployment: "", messages: [], trace: [], pending: null, uploads: [], artifacts: [], mcp_credential_saved: false, azure_credential_saved: false}; selected = null; attachedFile = null; pendingFile = null; manualTrace = []; enabled.clear(); $("#azure-key").value = ""; $("#mcp-key").value = ""; $("#mcp-remember").checked = false; $("#azure-remember").checked = false; $("#external-ai-consent").checked = false; $("#selected-name").textContent = "Select a tool"; $("#tool-description").textContent = ""; $("#arguments").value = "{}"; renderAttachment(); connectionState(); renderTools(); renderChat(); renderResult(); if (data.remember_error) notify(data.remember_error); else if (data.cleanup_warning) notify("An upload could not be removed immediately; the MCP server will expire it automatically.");});
function chooseFile(file) {
  if (file.size > 10 * 1024 * 1024) {promptLargeFile(); return;}
  if (!state.connected) {notify("Connect to an MCP server before attaching a file."); return;}
  if (working || state.pending) {notify("Wait for the current operation or approval to finish before attaching a file."); return;}
  if (attachedFile) {notify("Remove the current attachment before choosing another file."); return;}
  const extension = file.name.split(".").pop().toLowerCase();
  if (!["avro", "csv", "json", "parquet", "txt", "xls", "xlsx"].includes(extension)) {notify("Use an Avro, CSV, JSON, Parquet, TXT, XLS, or XLSX file."); return;}
  pendingFile = file; $("#file-input").value = ""; renderAttachment();
}
$("#file-input").onchange = event => {const file = event.target.files?.[0]; if (file) chooseFile(file);};
let dragDepth = 0;
function isFileDrag(event) {return Array.from(event.dataTransfer?.types || []).includes("Files");}
function setDropOverlay(visible) {
  $("#drop-overlay").classList.toggle("hidden", !visible);
  $("#drop-overlay").setAttribute("aria-hidden", String(!visible));
}
document.addEventListener("dragenter", event => {
  if (!isFileDrag(event)) return;
  event.preventDefault(); dragDepth += 1; setDropOverlay(true);
});
document.addEventListener("dragover", event => {
  if (!isFileDrag(event)) return;
  event.preventDefault(); event.dataTransfer.dropEffect = "copy";
});
document.addEventListener("dragleave", event => {
  if (!isFileDrag(event)) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) setDropOverlay(false);
});
document.addEventListener("drop", event => {
  if (!isFileDrag(event)) return;
  event.preventDefault(); dragDepth = 0; setDropOverlay(false);
  const files = Array.from(event.dataTransfer.files || []);
  if (files.length !== 1) {notify("Attach one file at a time."); return;}
  chooseFile(files[0]);
});
$("#remove-attachment").onclick = () => {
  if (attachedFile) busy("Removing", async () => {const data = await api(`/api/upload/${attachedFile.id}`, {}, "DELETE"); state.uploads = data.uploads; attachedFile = null; renderAttachment();});
  else {pendingFile = null; $("#file-input").value = ""; renderAttachment();}
};
$("#large-file-close").onclick = () => $("#large-file-dialog").close();
$("#large-file-dismiss").onclick = () => $("#large-file-dialog").close();
$("#model-form").onsubmit = event => {event.preventDefault(); busy("Configuring", async () => {
  const settings = {endpoint: $("#azure-endpoint").value.trim(), deployment: $("#azure-deployment").value.trim(), api_version: $("#azure-version").value.trim()};
  const rememberInBrowser = !state.credential_store_available && $("#azure-browser-remember").checked;
  const body = {...settings, api_key: $("#azure-key").value, consent: $("#azure-consent").checked, remember: state.credential_store_available && $("#azure-remember").checked}; $("#azure-key").value = "";
  const data = await api("/api/model", body);
  if (rememberInBrowser) {
    if (!writeAzureSettings(settings)) notify("Browser storage is unavailable; model settings were not remembered.");
  } else clearAzureSettings();
  state.model_configured = data.configured; state.deployment = data.deployment; state.azure_credential_saved = data.azure_credential_saved; state.messages = []; state.trace = []; state.pending = null; connectionState(); renderChat(); $("#settings-dialog").close(); view("agent"); if (data.remember_error) notify(data.remember_error);
});};
const prompts = {health: "Use the MCP tool to check service health.", issues: 'Validate these synthetic records: [{"id":"A","status":null},{"id":"A","status":null}]. Explain failures, propose corrected records, and validate the correction. Do not modify files.', file: "Run validate_file and scan_file on synthetic.csv. Summarize the results without raw samples, external AI analysis, or remediation."};
$("#prompt-example").onchange = event => {if (prompts[event.target.value]) $("#chat-input").value = prompts[event.target.value];};
$("#chat-form").onsubmit = event => {event.preventDefault(); const message = $("#chat-input").value.trim(); if (!message) return; busy("Thinking", async () => {
  $("#notice").classList.add("hidden");
  if (pendingFile) {
    const file = pendingFile; showProgress(`Uploading ${file.name} to the workbench`);
    attachedFile = await uploadFile(file, percentage => {
      if (percentage >= 100) showProgress("Saving attachment to MCP server");
      else showProgress(`Uploading ${file.name} to the workbench ${percentage}%`, percentage);
    });
    state.uploads = [...(state.uploads || []), attachedFile]; pendingFile = null; renderAttachment();
    showProgress("Preparing analysis request");
  }
  const data = await api("/api/chat", {message, tool_names: [...enabled], upload_ids: attachedFile ? [attachedFile.id] : [], allow_external_ai: Boolean(attachedFile && $("#external-ai-consent").checked), include_details: Boolean(attachedFile && $("#include-details-consent").checked)});
  Object.assign(state, data); $("#chat-input").value = ""; renderChat();
});};
async function approve(approved) {if (!state.pending) return; await busy(approved ? "Running" : "Thinking", async () => {const data = await api("/api/approve", {approval_id: state.pending.id, approved, include_data: approved && state.pending.name === "remediate_file" && returnRemediatedCsv}); Object.assign(state, data); renderChat(); renderResult();});}
async function approveAnalysis(approvalId) {
  await busy("Approving analysis", async () => {
    const data = await api("/api/approve-analysis", {approval_id: approvalId});
    Object.assign(state, data); renderChat();
    if (data.quick_approval_fallback) notify("The proposed call is outside one-click approval limits. Review the tool call before approving it.");
  });
}
$("#approve-call").onclick = () => approve(true); $("#deny-call").onclick = () => approve(false);
$("#clear-chat").onclick = () => busy("Clearing", async () => {Object.assign(state, await api("/api/chat/clear", {})); attachedFile = null; pendingFile = null; $("#file-input").value = ""; renderAttachment(); renderChat(); if (state.cleanup_warning) notify("An upload could not be removed immediately; the MCP server will expire it automatically.");});
(async () => {try {
  state = await api("/api/state"); csrf = state.csrf; $("#server-url").value = state.endpoint;
  const localAzureSettings = readAzureSettings();
  $("#azure-endpoint").value = state.azure_endpoint || localAzureSettings.endpoint || ""; $("#azure-deployment").value = state.azure_deployment || localAzureSettings.deployment || ""; $("#azure-version").value = state.azure_api_version || localAzureSettings.api_version || "2025-04-01-preview";
  const pipelineLink = $("#demo-pipeline-link");
  if (state.demo_url) {pipelineLink.href = state.demo_url; pipelineLink.classList.remove("hidden");}
  $("#mcp-remember").checked = Boolean(state.mcp_credential_saved); $("#azure-remember").checked = Boolean(state.azure_credential_saved);
  $("#mcp-remember").disabled = !state.credential_store_available; $("#azure-remember").disabled = !state.credential_store_available;
  $("#azure-remember-setting").classList.toggle("hidden", !state.credential_store_available);
  $("#azure-browser-remember-setting").classList.toggle("hidden", state.credential_store_available);
  $("#azure-browser-remember").checked = Boolean(localAzureSettings.endpoint);
  attachedFile = state.uploads?.[0] || null; renderAttachment();
  state.tools.filter(tool => tool.annotations?.readOnlyHint !== false).forEach(tool => enabled.add(tool.name)); connectionState(); renderTools(); renderChat(); if (state.tools.length) selectTool(state.tools[0]); if (!state.connected) openSettings();
} catch (error) {notify(error.message);} icons();})();