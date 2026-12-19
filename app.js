const $ = (id) => document.getElementById(id);
let rpc = null;
let nextId = 100;
let tools = [];

const TARGETS = ["127.0.0.1", "192.168.1.20", "localhost", "8.8.8.8", "example.com", "1.1.1.1"];
const PRESETS = [
  { label: "Scan a public IP", tool: "scan.tcp_connect", args: { target: "8.8.8.8", ports: [80, 443] } },
  { label: "Scan a blocked port (SMTP)", tool: "scan.tcp_connect", args: { target: "127.0.0.1", ports: [25] } },
  { label: "Analyze response headers", tool: "analyze.security_headers", args: { headers: { Server: "nginx/1.18.0", "X-Frame-Options": "DENY" } } },
  { label: "Batch recon without approval", tool: "workflow.batch_recon", args: { targets: ["127.0.0.1", "10.0.0.5"], ports: [80], role: "reviewer", approved: false } },
  { label: "Audit check with the wrong role", tool: "run.verify_audit", args: { role: "readonly" } },
];

function setStatus(text, cls) {
  $("status").textContent = text;
  $("dot").className = "dot " + (cls || "");
}

function call(name, args) {
  const request = { jsonrpc: "2.0", id: nextId++, method: "tools/call", params: { name, arguments: args } };
  const response = JSON.parse(rpc(JSON.stringify(request)));
  return { request, response };
}

function describe(response) {
  const r = response.result || {};
  const sc = r.structuredContent || {};
  const data = sc.data || {};
  if (response.error) return { ok: false, text: response.error.message };
  if (data.refusal) return { ok: false, text: data.refusal };
  return { ok: !r.isError, text: r.isError ? (data.error || "Tool returned an error.") : "" };
}

function checkScope() {
  const target = $("target").value.trim();
  if (!target) return;
  const { request, response } = call("scope.validate", { target });
  const d = describe(response);
  const data = ((response.result || {}).structuredContent || {}).data || {};
  const v = $("verdict");
  v.className = "verdict " + (d.ok ? "ok" : "bad");
  v.innerHTML = d.ok
    ? `<b class="okc">Allowed</b>${target} resolves to ${(data.resolved_addresses || []).join(", ")} under policy "${data.policy}".`
    : `<b class="badc">Refused</b>${escapeHtml(d.text)}`;
  $("scopeRaw").textContent = "-> " + JSON.stringify(request, null, 2) + "\n\n<- " + JSON.stringify(response, null, 2);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function exampleArgs(tool) {
  const props = (tool.inputSchema && tool.inputSchema.properties) || {};
  const out = {};
  for (const [k, spec] of Object.entries(props)) {
    if (k === "target") out[k] = "127.0.0.1";
    else if (k === "targets") out[k] = ["127.0.0.1"];
    else if (k === "url" || k === "base_url") out[k] = "http://127.0.0.1:8000/";
    else if (k === "ports") out[k] = [80, 443];
    else if (k === "port") out[k] = 443;
    else if (k === "role") out[k] = tool.requiredRole || "analyst";
    else if (k === "headers") out[k] = { Server: "nginx" };
    else if (k === "limit") out[k] = 5;
    else if (spec.type === "boolean") out[k] = false;
    else if (spec.type === "number" || spec.type === "integer") out[k] = 2;
    else out[k] = "";
  }
  return out;
}

function selectTool(name, args) {
  $("toolName").value = name;
  const tool = tools.find((t) => t.name === name);
  $("toolArgs").value = JSON.stringify(args || exampleArgs(tool || {}), null, 2);
}

function sendTool() {
  let args;
  try { args = JSON.parse($("toolArgs").value || "{}"); }
  catch (e) { $("toolOut").textContent = "Arguments aren't valid JSON: " + e.message; return; }
  const name = $("toolName").value;
  if (name === "workflow.autonomous_recon") {
    $("toolOut").textContent = "A full recon run needs network access, which browsers don't allow. The recorded run of this exact workflow is shown in section 3.";
    $("recorded").scrollIntoView({ behavior: "smooth" });
    return;
  }
  $("toolOut").textContent = "Running...";
  setTimeout(() => {
    try {
      const { request, response } = call(name, args);
      const d = describe(response);
      const head = d.ok ? "OK" : "REFUSED / ERROR: " + d.text;
      $("toolOut").textContent = head + "\n\n-> " + JSON.stringify(request, null, 2) + "\n\n<- " + JSON.stringify(response, null, 2);
    } catch (e) {
      $("toolOut").textContent = "Python raised: " + e.message;
    }
  }, 10);
}

function renderRecorded(rec) {
  const data = rec.recon.response.result.structuredContent.data;
  const sev = data.severity_counts || {};
  const tiles = [
    ["Status", data.status],
    ["Open ports", (data.open_ports || []).join(", ") || "none"],
    ["Risk score", `${data.risk.score} (${data.risk.band})`],
    ["Findings", Object.values(sev).reduce((a, b) => a + b, 0)],
  ];
  const steps = (data.steps || []).map((s) => {
    const rt = (s.data && s.data._tool_runtime) || {};
    return `<tr><td><code>${escapeHtml(s.tool)}</code></td><td class="${s.ok ? "okc" : "badc"}">${s.ok ? "ok" : "failed"}</td><td>${rt.elapsed_ms != null ? Math.round(rt.elapsed_ms) + " ms" : ""}</td><td>${escapeHtml(rt.execution_mode || "")}</td></tr>`;
  }).join("");
  const findings = (data.findings || []).map((f) =>
    `<tr><td><span class="sev ${f.severity}">${f.severity}</span></td><td><b>${escapeHtml(f.title)}</b><br>${escapeHtml(f.affected_asset || "")}<div class="note">${escapeHtml(f.recommendation || "")}</div></td></tr>`).join("");
  $("recorded").innerHTML = `
    <div class="tiles">${tiles.map(([k, v]) => `<div class="tile"><div class="k">${k}</div><div class="v">${escapeHtml(v)}</div></div>`).join("")}</div>
    <h2 style="margin-top:6px">Steps</h2>
    <table><tr><th>Tool</th><th>Result</th><th>Time</th><th>Ran in</th></tr>${steps}</table>
    <h2 style="margin-top:18px">Findings</h2>
    <table>${findings}</table>
    ${(data.warnings || []).length ? `<p class="note">Warnings: ${data.warnings.map(escapeHtml).join(" · ")}</p>` : ""}
    <details><summary>Full JSON-RPC response</summary><pre>${escapeHtml(JSON.stringify(rec.recon.response, null, 2))}</pre></details>`;
}

async function boot() {
  fetch("recorded.json").then((r) => r.json()).then(renderRecorded)
    .catch(() => { $("recorded").textContent = "Couldn't load the recorded run."; });

  TARGETS.forEach((t) => {
    const b = document.createElement("button");
    b.className = "chip"; b.textContent = t;
    b.onclick = () => { $("target").value = t; if (rpc) checkScope(); };
    $("targetChips").appendChild(b);
  });
  PRESETS.forEach((p) => {
    const b = document.createElement("button");
    b.className = "chip"; b.textContent = p.label;
    b.onclick = () => { if (rpc) { selectTool(p.tool, p.args); sendTool(); } };
    $("toolPresets").appendChild(b);
  });

  try {
    const pyodide = await loadPyodide();
    await pyodide.loadPackage(["sqlite3", "ssl"]);
    const zip = await (await fetch("sla.zip")).arrayBuffer();
    pyodide.unpackArchive(zip, "zip", { extractDir: "/app" });
    pyodide.runPython(`
import os, sys, json
os.environ["SECURITY_LAB_WORKER_CHILD"] = "1"   # run tools in-process: browsers can't start worker processes
sys.path.insert(0, "/app")
os.makedirs("/work", exist_ok=True); os.chdir("/work")
from security_lab_assistant.mcp_protocol import handle_request
from security_lab_assistant.policy import load_default_policy
POLICY = load_default_policy()
def rpc(s):
    return json.dumps(handle_request(json.loads(s), POLICY))
`);
    rpc = pyodide.globals.get("rpc");
    const list = JSON.parse(rpc(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })));
    tools = list.result.tools;
    $("toolName").innerHTML = tools.map((t) => `<option value="${t.name}">${t.name}${t.requiredRole ? "  (role: " + t.requiredRole + ")" : ""}</option>`).join("");
    $("toolName").onchange = () => selectTool($("toolName").value);
    selectTool("scan.tcp_connect", PRESETS[0].args);
    const ver = pyodide.runPython("import sys; sys.version.split()[0]");
    setStatus(`Engine ready: Python ${ver} running in your browser, ${tools.length} tools loaded`, "ok");
    $("checkBtn").disabled = false; $("callBtn").disabled = false;
    checkScope();
  } catch (e) {
    console.error(e);
    setStatus("Couldn't start the Python engine: " + e.message, "bad");
  }
}

$("checkBtn").onclick = checkScope;
$("target").addEventListener("keydown", (e) => { if (e.key === "Enter" && rpc) checkScope(); });
$("callBtn").onclick = sendTool;
boot();
