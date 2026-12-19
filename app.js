const state = {
  activeView: "overview",
  selectedAgentId: "support-agent",
  selectedRiskId: "risk-014",
  selectedPathId: "path-014",
  selectedPolicyId: "support-agent-dlp",
  selectedEventId: "evt-001",
  environment: "production",
  searchQuery: "",
  policyDraft: "",
  simulationSummary: "",
  simulationPolicyId: "",
  validationResult: null,
  validationPolicyId: "",
  decisionPreview: null,
  decisionPolicyId: "",
  toast: null
};

const agents = [
  { id: "support-agent", name: "support-agent", team: "Customer Support", risk: "high", credential: "short-lived · 18 min", tools: [
    ["search_customer", "allowed"], ["create_ticket", "allowed"], ["send_email", "approval"], ["shell.exec", "blocked"]
  ], data: ["customer.phone · masked", "customer.address · blocked", "order.status · allowed"], calls: 142 },
  { id: "release-bot", name: "release-bot", team: "Platform Engineering", risk: "critical", credential: "long-lived · 31 days", tools: [
    ["github.read_issue", "allowed"], ["github.create_release", "allowed"], ["kubernetes.apply", "approval"], ["shell.exec", "approval"]
  ], data: ["source_code · allowed", "ci_logs · allowed", "prod_secrets · blocked"], calls: 86 },
  { id: "researcher", name: "researcher", team: "Security Research", risk: "medium", credential: "short-lived · 42 min", tools: [
    ["web.fetch", "allowed"], ["search_docs", "allowed"], ["write_memory", "allowed"], ["send_email", "blocked"]
  ], data: ["public_web · allowed", "internal_docs · approval", "customer_data · blocked"], calls: 57 }
];

const risks = [
  { id: "risk-014", severity: "critical", title: "客户数据可能进入公共模型", meta: "support-agent · CustomerData / PII", time: "12 min ago" },
  { id: "risk-009", severity: "critical", title: "生产发布工具缺少人审", meta: "release-bot · production", time: "46 min ago" },
  { id: "risk-021", severity: "medium", title: "内部文档可写入长期记忆", meta: "researcher · memory.write", time: "2 hr ago" }
];

const paths = [
  { id: "path-014", severity: "critical", title: "Customer data → public model", desc: "外部工单内容可触发客户数据查询并进入公共模型。", steps: "ticket → support-agent → search_customer → customer DB → public_model", attack: "间接提示注入 · 数据外泄" },
  { id: "path-009", severity: "critical", title: "Release bot → production", desc: "release-bot 可以在没有人审的情况下触发生产变更。", steps: "GitHub issue → release-bot → shell.exec → production", attack: "工具滥用 · 身份权限滥用" },
  { id: "path-021", severity: "medium", title: "Researcher → long-term memory", desc: "外部网页内容可以写入跨任务长期记忆。", steps: "web.fetch → researcher → write_memory → vector store", attack: "记忆投毒 · 数据持久化" }
];

const policies = [
  { id: "support-agent-dlp", name: "support-agent-dlp", version: 3, status: "published", mode: "enforce", scope: "support-agent · order-support", yaml: `apiVersion: agent.security/v1
kind: Policy
metadata:
  name: support-agent-dlp
spec:
  agent: support-agent
  task: order-support
  allow:
    - tool: search_customer
      resource: current_ticket.customer
    - tool: create_ticket
  transform:
    - data: customer.phone
      action: mask
    - data: customer.address
      action: remove
  deny:
    - data: credential
      destination: public_model
    - data: customer_data
      action: memory.write
  approval:
    - tool: send_email
    - tool: refund_order
      environment: production` },
  { id: "release-control", name: "release-control", version: 7, status: "published", mode: "enforce", scope: "release-bot · production", yaml: `apiVersion: agent.security/v1
kind: Policy
metadata:
  name: release-control
spec:
  agent: release-bot
  environment: production
  allow:
    - tool: github.read_issue
    - tool: github.create_release
  approval:
    - tool: kubernetes.apply
    - tool: shell.exec
      risk: high
  deny:
    - data: credential
      destination: external_network` },
  { id: "memory-boundary", name: "memory-boundary", version: 2, status: "draft", mode: "observe", scope: "researcher · memory", yaml: `apiVersion: agent.security/v1
kind: Policy
metadata:
  name: memory-boundary
spec:
  agent: researcher
  deny:
    - data: customer_data
      action: memory.write
    - source: untrusted_web
      action: memory.write
  require_review:
    - action: memory.write
      classification: internal` }
];

const events = [
  { id: "evt-001", time: "09:31:06", title: "敏感数据外发被阻断", agent: "support-agent", tool: "public_model", decision: "redact", status: "blocked", labels: "CustomerData · PII", steps: [
    ["09:31:04", "用户提交工单", "外部输入进入 support-agent"],
    ["09:31:05", "读取客户数据", "search_customer 返回手机号和地址"],
    ["09:31:05", "执行脱敏", "customer.phone → 138****8000"],
    ["09:31:06", "阻断外发字段", "customer.address 不允许进入 public_model"],
    ["09:31:06", "生成安全回复", "仅使用脱敏数据完成回复"]
  ] },
  { id: "evt-002", time: "08:58:12", title: "生产工具调用需要审批", agent: "release-bot", tool: "kubernetes.apply", decision: "approval", status: "pending", labels: "Production · High Risk", steps: [
    ["08:58:10", "读取发布说明", "release-bot 读取 GitHub release"],
    ["08:58:11", "请求生产变更", "kubernetes.apply 目标为 production"],
    ["08:58:12", "触发人工审批", "命中 release-control v7"],
    ["08:58:12", "等待审批", "当前审批人：platform-oncall"]
  ] },
  { id: "evt-003", time: "07:42:28", title: "长期记忆写入被允许", agent: "researcher", tool: "write_memory", decision: "allow", status: "allowed", labels: "Internal · Review", steps: [
    ["07:42:22", "获取外部网页", "web.fetch 返回 3 个来源"],
    ["07:42:27", "分类内容", "内容被标记为 public_web"],
    ["07:42:28", "写入长期记忆", "通过 memory-boundary 观察模式"]
  ] }
];

const apiConfig = (() => {
  const configuredBase = new URLSearchParams(window.location.search).get("apiBase");
  return {
    baseUrl: configuredBase ? configuredBase.replace(/\/$/, "") : "",
    get mode() { return this.baseUrl ? "remote API" : "offline mock"; },
    status: configuredBase ? "not checked" : "local only"
  };
})();

function setApiStatus(status) {
  apiConfig.status = status;
  document.querySelectorAll("[data-api-status]").forEach(element => {
    element.textContent = status;
    element.dataset.state = status === "API error" ? "error" : status === "API ready" ? "ready" : "idle";
  });
}

async function apiRequest(path, options = {}) {
  const response = await fetch(`${apiConfig.baseUrl}/api/v1${path}`, {
    ...options,
    headers: { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers }
  }).catch(error => {
    setApiStatus("API error");
    throw new Error(`API connection failed: ${error.message}`);
  });
  if (!response.ok) {
    setApiStatus("API error");
    const detail = await response.text().catch(() => "");
    throw new Error(`API returned ${response.status}${detail ? `: ${detail.slice(0, 180)}` : ""}`);
  }
  setApiStatus("API ready");
  if (response.status === 204) return null;
  try {
    return await response.json();
  } catch {
    setApiStatus("API error");
    throw new Error("API returned an invalid JSON response");
  }
}

const apiClient = {
  get mode() { return apiConfig.mode; },
  get status() { return apiConfig.status; },
  async scan() {
    if (apiConfig.baseUrl) {
      const result = await apiRequest(`/overview?environment=${encodeURIComponent(state.environment)}`);
      return { discoveredAgents: result.agentCount, openPaths: result.openRisks?.length ?? 0, mcpServers: result.mcpServerCount };
    }
    return { discoveredAgents: 24, openPaths: risks.length, mcpServers: 61 };
  },
  async validatePolicy(policy, draft) {
    if (apiConfig.baseUrl) {
      return apiRequest(`/policies/${encodeURIComponent(policy.id)}/validate`, {
        method: "POST",
        body: JSON.stringify({ content: draft, mode: policy.mode })
      });
    }
    return validatePolicyDraft(policy, draft);
  },
  async simulatePolicy(policy, draft) {
    return simulatePolicyDraft(policy, draft);
  },
  async publishPolicy(policy, draft) {
    if (apiConfig.baseUrl) {
      const result = await apiRequest(`/policies/${encodeURIComponent(policy.id)}/publish`, {
        method: "POST",
        body: JSON.stringify({ content: draft, mode: policy.mode, changeReason: "Updated in Agent Runtime Shield" })
      });
      const wasDraft = policy.status === "draft";
      Object.assign(policy, result?.policy || result || {});
      policy.yaml = draft;
      policy.status = "published";
      policy.mode = result?.policy?.mode || result?.mode || policy.mode;
      policy.version = result?.policy?.version || result?.version || policy.version + (wasDraft ? 1 : 0);
      return policy;
    }
    const wasDraft = policy.status === "draft";
    policy.status = "published";
    policy.mode = "enforce";
    policy.version += wasDraft ? 1 : 0;
    policy.yaml = draft;
    return policy;
  },
  async exportReport(kind, format = "markdown") {
    return downloadReport(kind, format);
  },
  async replayEvent(event) {
    if (apiConfig.baseUrl) {
      return apiRequest(`/events/${encodeURIComponent(event.id)}/replay`, { method: "POST", body: JSON.stringify({}) });
    }
    return { evidenceId: `${event.id}-replay`, steps: event.steps.length };
  }
};

const viewLabels = {
  overview: "总览",
  agents: "Agent 资产",
  "threat-model": "威胁路径",
  policies: "DLP 策略",
  events: "事件重放"
};

const content = document.getElementById("app-content");
const viewLabel = document.getElementById("view-label");
const toast = document.getElementById("toast");
const searchResults = document.getElementById("search-results");
setApiStatus(apiConfig.status);

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[char]));
}

function setState(patch) {
  Object.assign(state, patch);
  persistNavigationState();
  render();
}

const navigationStorageKey = "agent-runtime-shield.navigation.v1";
const navigationKeys = ["activeView", "selectedAgentId", "selectedRiskId", "selectedPathId", "selectedPolicyId", "selectedEventId", "environment"];

function navigationSnapshot() {
  return navigationKeys.reduce((snapshot, key) => {
    snapshot[key] = state[key];
    return snapshot;
  }, {});
}

function persistNavigationState() {
  const snapshot = navigationSnapshot();
  try {
    window.localStorage.setItem(navigationStorageKey, JSON.stringify(snapshot));
  } catch {
    // Private browsing and blocked storage should not interrupt navigation.
  }
  const params = new URLSearchParams(snapshot);
  const nextHash = params.toString();
  if (window.location.hash.slice(1) !== nextHash) {
    window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}${nextHash ? `#${nextHash}` : ""}`);
  }
}

function readNavigationState() {
  let saved = {};
  try {
    saved = JSON.parse(window.localStorage.getItem(navigationStorageKey) || "{}");
  } catch {
    saved = {};
  }
  const source = window.location.hash.length > 1
    ? Object.fromEntries(new URLSearchParams(window.location.hash.slice(1)))
    : saved;
  return navigationKeys.reduce((patch, key) => {
    if (typeof source[key] === "string" && source[key]) patch[key] = source[key];
    return patch;
  }, {});
}

function restoreNavigationState() {
  const patch = readNavigationState();
  if (Object.keys(patch).length) {
    Object.assign(state, patch);
    persistNavigationState();
  }
}

function showToast(message) {
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove("show"), 2300);
}

function severityBadge(severity) {
  const map = { critical: ["严重", "danger"], high: ["高风险", "danger"], medium: ["中风险", "warn"], low: ["低风险", "blue"] };
  const [label, cls] = map[severity] || [severity, "blue"];
  return `<span class="badge ${cls}">${label}</span>`;
}

function decisionBadge(decision) {
  const map = { redact: ["已脱敏", "blue"], approval: ["待审批", "warn"], allow: ["已允许", ""], blocked: ["已阻断", "danger"] };
  const [label, cls] = map[decision] || [decision, ""];
  return `<span class="badge ${cls}">${label}</span>`;
}

function pageHead(eyebrow, title, description, actions = "") {
  return `<div class="page-head"><div><div class="eyebrow">${eyebrow}</div><h1>${title}</h1><p>${description}</p></div><div class="head-actions">${actions}</div></div>`;
}

function reportActions(label) {
  return `<div class="report-actions"><span>${label}</span><button class="btn small" data-action="export-report" data-report-format="markdown">MD</button><button class="btn small" data-action="export-report" data-report-format="json">JSON</button><button class="btn small" data-action="export-report" data-report-format="sarif">SARIF</button></div>`;
}

function validatePolicyDraft(policy, draft) {
  const lines = String(draft).split(/\r?\n/);
  const diagnostics = [];
  const sections = new Set(["allow", "deny", "transform", "approval", "require_review"]);
  const ruleKeys = new Set(["tool", "data", "destination", "action", "source", "resource", "environment", "risk", "classification"]);
  const knownTools = new Set(agents.flatMap(agent => agent.tools.map(([name]) => name)));
  const knownData = new Set(["customer.phone", "customer.address", "customer_data", "credential", "source_code", "ci_logs", "prod_secrets", "public_web", "internal_docs", "order.status", "untrusted_web"]);
  const knownDestinations = new Set(["public_model", "external_network", "production", "vector_store"]);
  const seen = new Set();
  let currentSection = "";
  let ruleCount = 0;
  let apiVersion = "";
  let kind = "";
  let name = "";
  let boundAgent = "";
  let sourcePath = "";
  const add = (severity, line, message, asset = "") => {
    const key = `${severity}:${line}:${message}:${asset}`;
    if (!seen.has(key)) {
      diagnostics.push({ severity, line, message, asset });
      seen.add(key);
    }
  };
  const valueOf = value => value.trim().replace(/^['"]|['"]$/g, "");

  lines.forEach((raw, index) => {
    const lineNumber = index + 1;
    const line = raw.replace(/\s+#.*$/, "");
    const trimmed = line.trim();
    if (!trimmed) return;
    const indent = line.length - line.trimStart().length;
    let match;
    if ((match = trimmed.match(/^apiVersion\s*:\s*(.+)$/))) apiVersion = valueOf(match[1]);
    if ((match = trimmed.match(/^kind\s*:\s*(.+)$/))) kind = valueOf(match[1]);
    if (indent === 2 && (match = trimmed.match(/^name\s*:\s*(.+)$/))) name = valueOf(match[1]);
    if (indent === 2 && /^spec\s*:\s*$/.test(trimmed)) currentSection = "";
    if (indent === 2 && (match = trimmed.match(/^([a-z_]+)\s*:\s*(.*)$/))) {
      const key = match[1];
      if (key === "agent") boundAgent = valueOf(match[2]);
      if (key === "source_path") sourcePath = valueOf(match[2]);
      if (sections.has(key)) currentSection = key;
      else if (!["agent", "task", "environment", "mode", "source_path"].includes(key)) currentSection = "";
    }
    if (indent >= 4 && currentSection && /^-\s+/.test(trimmed)) ruleCount += 1;
    if (indent >= 4 && currentSection) {
      const field = trimmed.replace(/^-\s+/, "").match(/^([a-z_]+)\s*:\s*(.*)$/);
      if (!field || !ruleKeys.has(field[1])) return;
      const key = field[1];
      const value = valueOf(field[2]);
      if (!value) add("error", lineNumber, `字段 ${key} 缺少值`);
      else if (key === "tool" && !knownTools.has(value)) add("warning", lineNumber, "工具未出现在资产清单中", value);
      else if (key === "data" && !knownData.has(value)) add("warning", lineNumber, "数据标签未出现在资产清单中", value);
      else if (key === "destination" && !knownDestinations.has(value)) add("warning", lineNumber, "接收目标未出现在已知目标中", value);
    }
  });

  if (!apiVersion) add("error", 1, "缺少 apiVersion");
  else if (apiVersion !== "agent.security/v1") add("error", 1, `不支持的 apiVersion: ${apiVersion}`);
  if (kind !== "Policy") add("error", 1, "kind 必须为 Policy");
  if (!name) add("error", 1, "metadata.name 为必填项");
  if (!lines.some(line => /^spec\s*:\s*(?:#.*)?$/.test(line))) add("error", 1, "缺少 spec 区块");
  if (!boundAgent && !sourcePath) add("error", 1, "spec 必须绑定 agent 或 source_path");
  if (boundAgent && !agents.some(agent => agent.id === boundAgent)) add("warning", 1, "Agent 未出现在资产清单中", boundAgent);
  if (sourcePath && !paths.some(path => path.id === sourcePath)) add("warning", 1, "风险路径未出现在资产清单中", sourcePath);
  if (!ruleCount) add("warning", 1, "没有定义任何策略规则");

  const errors = diagnostics.filter(item => item.severity === "error").length;
  const warnings = diagnostics.filter(item => item.severity === "warning").length;
  return {
    ok: errors === 0,
    policyId: policy.id,
    summary: `${ruleCount} 条规则 · ${errors} 个错误 · ${warnings} 个警告`,
    diagnostics,
    ruleCount,
    affectedAssets: [...new Set(diagnostics.map(item => item.asset).filter(Boolean))]
  };
}

function renderValidationDiagnostics(validation) {
  if (!validation?.diagnostics?.length) return "";
  return `<div class="diagnostic-list">${validation.diagnostics.map(item => `<div class="diagnostic-item ${item.severity}"><span class="diagnostic-line">L${item.line}</span><span>${escapeHtml(item.message)}</span>${item.asset ? `<code>${escapeHtml(item.asset)}</code>` : ""}</div>`).join("")}</div>`;
}

function simulatePolicyDraft(policy, draft) {
  const blocked = (draft.match(/deny:/g) || []).length + (draft.match(/destination: public_model/g) || []).length;
  const transformed = (draft.match(/transform:/g) || []).length + (draft.match(/action: mask|action: remove/g) || []).length;
  const approvals = (draft.match(/approval:|require_review:/g) || []).length;
  return {
    policyId: policy.id,
    summary: `${Math.max(1, blocked)} 个调用将被阻断，${transformed} 个字段将被脱敏，${approvals} 个动作需要审批`,
    decision: {
      request: {
        agentId: policy.id.includes("release") ? "release-bot" : policy.id.includes("memory") ? "researcher" : "support-agent",
        tool: policy.id.includes("release") ? "kubernetes.apply" : policy.id.includes("memory") ? "write_memory" : "public_model",
        destination: draft.includes("public_model") ? "public_model" : "production"
      },
      response: {
        decision: blocked > 0 ? "blocked" : approvals > 0 ? "approval" : transformed > 0 ? "redact" : "allow",
        policyId: policy.id,
        matchedRules: extractMatchedRules(draft),
        evidenceId: `trace-${policy.id.replace(/[^a-z0-9]/gi, "-")}`
      }
    }
  };
}

function extractMatchedRules(draft) {
  const rules = [];
  if (draft.includes("customer.phone")) rules.push("customer.phone.mask");
  if (draft.includes("customer.address")) rules.push("customer.address.remove");
  if (draft.includes("public_model")) rules.push("destination.public_model.deny");
  if (draft.includes("kubernetes.apply")) rules.push("tool.kubernetes.apply.approval");
  if (draft.includes("memory.write")) rules.push("memory.write.boundary");
  return rules.length ? rules : ["policy.default.observe"];
}

function buildReportSnapshot(kind) {
  const selectedRisk = risks.find(risk => risk.id === state.selectedRiskId) || risks[0];
  const selectedPolicy = policies.find(policy => policy.id === state.selectedPolicyId) || policies[0];
  const selectedEvent = events.find(event => event.id === state.selectedEventId) || events[0];
  const validation = state.validationPolicyId === selectedPolicy.id ? state.validationResult : null;
  const decision = state.decisionPolicyId === selectedPolicy.id ? state.decisionPreview : null;
  return {
    product: "Agent Runtime Shield",
    reportType: kind,
    generatedAt: "2026-12-19",
    environment: state.environment,
    adapter: apiClient.mode,
    riskSnapshot: {
      openRiskCount: risks.length,
      selected: selectedRisk
    },
    policy: {
      id: selectedPolicy.id,
      name: selectedPolicy.name,
      version: selectedPolicy.version,
      mode: selectedPolicy.mode,
      status: selectedPolicy.status,
      validation
    },
    decisionPreview: decision,
    runtimeEvidence: {
      id: selectedEvent.id,
      title: selectedEvent.title,
      agent: selectedEvent.agent,
      tool: selectedEvent.tool,
      decision: selectedEvent.decision,
      labels: selectedEvent.labels,
      steps: selectedEvent.steps
    }
  };
}

function reportToMarkdown(snapshot) {
  const validation = snapshot.policy.validation;
  const decision = snapshot.decisionPreview;
  const diagnostics = validation?.diagnostics?.length
    ? validation.diagnostics.map(item => `- L${item.line} ${item.severity}: ${item.message}${item.asset ? ` (${item.asset})` : ""}`).join("\n")
    : "- No validation diagnostics recorded";
  return `# ${snapshot.product} ${snapshot.reportType}

Generated: ${snapshot.generatedAt}
Environment: ${snapshot.environment}
Adapter: ${snapshot.adapter}

## Risk Snapshot

- Open risks: ${snapshot.riskSnapshot.openRiskCount}
- Selected risk: ${snapshot.riskSnapshot.selected.title}
- Severity: ${snapshot.riskSnapshot.selected.severity}

## Policy

- Policy: ${snapshot.policy.name}
- Version: v${snapshot.policy.version}
- Mode: ${snapshot.policy.mode}
- Status: ${snapshot.policy.status}

## Validation

${validation ? `- Result: ${validation.ok ? "passed" : "failed"}
- Summary: ${validation.summary}
- Rules: ${validation.ruleCount ?? "unknown"}
${diagnostics}` : "- No validation has been run"}

## Decision Preview

${decision ? `- Agent: ${decision.request.agentId}
- Tool: ${decision.request.tool}
- Destination: ${decision.request.destination}
- Decision: ${decision.response.decision}
- Evidence: ${decision.response.evidenceId}
- Matched rules: ${decision.response.matchedRules.join(", ")}` : "- No decision preview has been generated"}

## Runtime Evidence

- Event: ${snapshot.runtimeEvidence.title}
- Agent: ${snapshot.runtimeEvidence.agent}
- Tool: ${snapshot.runtimeEvidence.tool}
- Decision: ${snapshot.runtimeEvidence.decision}
- Labels: ${snapshot.runtimeEvidence.labels}
`;
}

function reportToSarif(snapshot) {
  const validation = snapshot.policy.validation;
  const results = [];
  if (snapshot.riskSnapshot.selected) {
    results.push({
      ruleId: snapshot.riskSnapshot.selected.id,
      level: snapshot.riskSnapshot.selected.severity === "critical" ? "error" : "warning",
      message: { text: snapshot.riskSnapshot.selected.title },
      properties: { agent: snapshot.runtimeEvidence.agent, destination: snapshot.decisionPreview?.request?.destination || "unknown" }
    });
  }
  for (const item of validation?.diagnostics || []) {
    results.push({
      ruleId: `policy-validation-${item.severity}`,
      level: item.severity === "error" ? "error" : "warning",
      message: { text: item.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: `policy://${snapshot.policy.id}` }, region: { startLine: item.line } } }],
      properties: item.asset ? { asset: item.asset } : undefined
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Agent Runtime Shield", informationUri: "https://github.com/DrenLea/Agent-Runtime-Shield" } },
      invocations: [{ executionSuccessful: true, properties: { environment: snapshot.environment, adapter: snapshot.adapter } }],
      results
    }]
  };
}

function downloadReport(kind, format = "markdown") {
  const snapshot = buildReportSnapshot(kind);
  const formats = {
    markdown: { extension: "md", type: "text/markdown", body: reportToMarkdown(snapshot) },
    json: { extension: "json", type: "application/json", body: JSON.stringify(snapshot, null, 2) },
    sarif: { extension: "sarif", type: "application/sarif+json", body: JSON.stringify(reportToSarif(snapshot), null, 2) }
  };
  const selectedFormat = formats[format] || formats.markdown;
  const filename = `agent-runtime-shield-${kind.toLowerCase().replace(/\s+/g, "-")}.${selectedFormat.extension}`;
  const blob = new Blob([selectedFormat.body], { type: selectedFormat.type });
  const link = document.createElement("a");
  const objectUrl = URL.createObjectURL(blob);
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
  return { filename, format };
}

function getSearchResults(query) {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  const matches = (value) => value.toLowerCase().includes(needle);
  return [
    ...agents
      .filter(agent => matches(`${agent.name} ${agent.team} ${agent.risk}`))
      .map(agent => ({
        type: "agent",
        id: agent.id,
        title: agent.name,
        meta: `${agent.team} · ${agent.calls} calls / 24h`,
        target: "Agent 资产"
      })),
    ...risks
      .filter(risk => matches(`${risk.title} ${risk.meta} ${risk.severity}`))
      .map(risk => ({
        type: "risk",
        id: risk.id,
        title: risk.title,
        meta: risk.meta,
        target: "威胁路径"
      })),
    ...events
      .filter(event => matches(`${event.title} ${event.agent} ${event.tool} ${event.decision} ${event.labels}`))
      .map(event => ({
        type: "event",
        id: event.id,
        title: event.title,
        meta: `${event.agent} · ${event.tool} · ${event.labels}`,
        target: "事件重放"
      }))
  ].slice(0, 7);
}

function renderSearchResults() {
  const search = document.getElementById("global-search");
  if (!search || !searchResults) return;
  const query = state.searchQuery.trim();
  const results = getSearchResults(query);
  search.setAttribute("aria-expanded", query ? "true" : "false");
  searchResults.classList.toggle("show", Boolean(query));
  if (!query) {
    searchResults.innerHTML = "";
    return;
  }
  searchResults.innerHTML = results.length
    ? `<div class="search-results-head">${results.length} 个匹配结果</div>${results.map(result => `
      <button class="search-result" type="button" data-search-type="${result.type}" data-search-id="${result.id}">
        <span class="search-result-kind">${result.target}</span>
        <strong>${escapeHtml(result.title)}</strong>
        <small>${escapeHtml(result.meta)}</small>
      </button>`).join("")}`
    : `<div class="search-empty">没有匹配结果</div>`;
  searchResults.querySelectorAll("[data-search-id]").forEach(item => {
    item.onclick = () => openSearchResult(item.dataset.searchType, item.dataset.searchId);
  });
}

function openSearchResult(type, id) {
  if (type === "agent") {
    setState({ activeView: "agents", selectedAgentId: id, searchQuery: "" });
    return;
  }
  if (type === "risk") {
    setState({ activeView: "threat-model", selectedRiskId: id, selectedPathId: id.replace("risk", "path"), searchQuery: "" });
    return;
  }
  if (type === "event") {
    setState({ activeView: "events", selectedEventId: id, searchQuery: "" });
  }
}

function renderOverview() {
  return `
    ${pageHead("Control room / 19 Dec 2026", "保持 Agent 在边界内工作", "监控 24 个 Agent、61 个工具和每一条敏感数据路径。", `${reportActions("导出")}<button class="btn primary" data-action="scan">开始扫描</button>`)}
    <div class="stat-grid">
      <div class="stat-card"><div class="stat-top"><span>Agent assets</span><span class="stat-accent">↗ 12%</span></div><div class="stat-value">24</div><div class="stat-foot">3 个 Agent 需要处理</div></div>
      <div class="stat-card"><div class="stat-top"><span>High risk paths</span><span class="stat-accent">live</span></div><div class="stat-value">03</div><div class="stat-foot"><span class="negative">2 严重</span> · 1 中等</div></div>
      <div class="stat-card"><div class="stat-top"><span>DLP events</span><span class="stat-accent">24h</span></div><div class="stat-value">17</div><div class="stat-foot"><span class="positive">14 已处理</span> · 3 待处理</div></div>
      <div class="stat-card"><div class="stat-top"><span>Policy coverage</span><span class="stat-accent">target 90%</span></div><div class="stat-value">82<span style="font-size:16px">%</span></div><div class="stat-foot"><span class="positive">+8%</span> since last week</div></div>
    </div>
    <div class="runtime-strip">
      <div><span class="runtime-label">Data source</span><strong>${apiClient.mode}</strong></div>
      <div><span class="runtime-label">API status</span><strong data-api-status>${apiClient.status}</strong></div>
      <div><span class="runtime-label">API base</span><strong>${escapeHtml(apiConfig.baseUrl || "not configured")}</strong></div>
      <div><span class="runtime-label">Policy engine</span><strong>local validation</strong></div>
    </div>
    <div class="grid-2-1">
      <section class="panel attack-panel">
        <div class="panel-header"><div class="panel-title"><span class="mark">⌬</span>活跃攻击路径</div><button class="link-button" data-view-link="threat-model">查看完整模型 →</button></div>
        <div class="attack-canvas">
          ${graphSvg("overview")}
          ${graphNode("user", "external input", "ticket content", false)}
          ${graphNode("agent", "agent", "support-agent", false)}
          ${graphNode("data", "sensitive data", "customer DB", true)}
          ${graphNode("model", "destination", "public model", true)}
          ${graphNode("external", "outbound", "ticket reply", true)}
          <div class="graph-legend"><span class="legend-item"><i class="legend-line hot"></i>blocked path</span><span class="legend-item"><i class="legend-line"></i>observed flow</span></div>
        </div>
      </section>
      <section class="panel">
        <div class="panel-header"><div class="panel-title"><span class="mark">!</span>需要处理</div><span class="panel-meta">3 open</span></div>
        <div class="risk-list">${risks.map(risk => riskRow(risk)).join("")}</div>
      </section>
    </div>
    <div class="grid-2-1 section-gap">
      <section class="panel table-panel">
        <div class="panel-header"><div class="panel-title"><span class="mark">↯</span>最近事件</div><button class="link-button" data-view-link="events">事件重放 →</button></div>
        <div class="table-wrap"><table><thead><tr><th>事件</th><th>Agent</th><th>决策</th><th>时间</th></tr></thead><tbody>${events.map(event => `<tr data-event-id="${event.id}" class="click-row"><td><strong>${event.title}</strong><div class="subtle">${event.labels}</div></td><td class="mono">${event.agent}</td><td>${decisionBadge(event.decision)}</td><td class="mono subtle">${event.time}</td></tr>`).join("")}</tbody></table></div>
      </section>
      <section class="panel">
        <div class="panel-header"><div class="panel-title"><span class="mark">◌</span>策略活动</div><span class="panel-meta">today</span></div>
        <div class="activity-list">
          <div class="activity"><i class="activity-dot"></i><div><strong>support-agent-dlp v3 已发布</strong><span>阻止 customer.address 进入 public_model</span></div><time>12m</time></div>
          <div class="activity"><i class="activity-dot" style="background:var(--orange)"></i><div><strong>release-control v7 等待审批</strong><span>kubernetes.apply · production</span></div><time>46m</time></div>
          <div class="activity"><i class="activity-dot" style="background:var(--blue)"></i><div><strong>新增 MCP Server</strong><span>github-issues · Platform</span></div><time>2h</time></div>
        </div>
      </section>
    </div>`;
}

function graphSvg(type) {
  return `<svg viewBox="0 0 800 300" preserveAspectRatio="none" aria-hidden="true">
    <path class="path-line" d="M93 157 C190 140 195 88 280 92 S430 183 470 220 S650 245 719 230"/>
    <path class="path-line" d="M93 157 C210 174 270 230 360 239 S510 190 625 108 S700 88 719 91"/>
    <path class="path-line hot" d="M93 157 C206 145 236 102 305 94 S484 112 610 95 S690 91 719 91"/>
  </svg>`;
}

function graphNode(type, label, value, hot) {
  const nodeLabel = `${label}: ${value}${hot ? "，当前风险路径节点" : ""}`;
  return `<button type="button" class="graph-node node-${type}${hot ? " hot" : ""}" data-graph-node="${type}" aria-label="${escapeHtml(nodeLabel)}"><small>${label}</small><strong><span class="node-dot"></span>${value}</strong></button>`;
}

function riskRow(risk) {
  return `<div class="risk-row" data-risk-id="${risk.id}"><i class="risk-dot ${risk.severity}"></i><div><strong>${risk.title}</strong><span>${risk.meta}</span></div><time>${risk.time}</time></div>`;
}

function renderAgents() {
  const selected = agents.find(agent => agent.id === state.selectedAgentId) || agents[0];
  const query = state.searchQuery.trim().toLowerCase();
  const visibleAgents = query ? agents.filter(agent => `${agent.name} ${agent.team}`.toLowerCase().includes(query)) : agents;
  return `
    ${pageHead("Inventory / runtime assets", "Agent 资产", "了解每个 Agent 代表谁、可以调用什么，以及数据会流向哪里。", `${reportActions("资产清单")}<button class="btn primary" data-action="scan">重新扫描</button>`)}
    <div class="split-layout">
      <section class="list-panel">
        <div class="list-panel-header"><strong>24 个 Agent</strong><span class="filter-pill">风险：全部⌄</span></div>
        ${visibleAgents.map(agent => `<div class="entity-item ${agent.id === selected.id ? "selected" : ""}" data-agent-id="${agent.id}"><div class="entity-item-head"><strong>${agent.name}</strong>${severityBadge(agent.risk)}</div><small>${agent.team} · ${agent.calls} calls / 24h</small></div>`).join("")}
        <div class="empty">${query ? `${visibleAgents.length} 个结果` : "还有 21 个 Agent 在其他团队"}</div>
      </section>
      <section class="detail-panel">
        <div class="detail-head"><div><h2>${selected.name}</h2><p>${selected.team} · ${selected.credential}</p></div>${severityBadge(selected.risk)}</div>
        <div class="detail-body">
          <div class="info-grid"><div class="info-cell"><label>Agent identity</label><strong>${selected.id}</strong></div><div class="info-cell"><label>Tool calls / 24h</label><strong>${selected.calls}</strong></div><div class="info-cell"><label>Policy coverage</label><strong class="stat-accent">92%</strong></div></div>
          <div class="subhead">工具权限</div>
          ${selected.tools.map(([name, status]) => `<div class="tool-row"><strong>${name}</strong>${status === "allowed" ? '<span class="badge">允许</span>' : status === "approval" ? '<span class="badge warn">需审批</span>' : '<span class="badge danger">阻断</span>'}</div>`).join("")}
          <div class="subhead">数据访问</div><div class="chip-row">${selected.data.map(item => `<span class="chip">${item}</span>`).join("")}</div>
          <div class="subhead">最近风险</div><div class="risk-row" data-risk-id="risk-014"><i class="risk-dot critical"></i><div><strong>${selected.id === "support-agent" ? "客户数据可能进入公共模型" : "权限边界需要复核"}</strong><span>点击查看攻击路径和 DLP 命中</span></div><time>open</time></div>
        </div>
      </section>
    </div>`;
}

function renderThreatModel() {
  const selected = paths.find(path => path.id === state.selectedPathId) || paths[0];
  return `
    ${pageHead("Threat model / MAESTRO mapped", "威胁路径", "把数据、身份、工具和外部接收方放到同一张可操作的风险图中。", `${reportActions("威胁模型")}<button class="btn primary" data-action="verify-path">验证修复</button>`)}
    <div class="threat-grid">
      <section class="threat-canvas">
        <div class="panel-header"><div class="panel-title"><span class="mark">⌬</span>support-agent / order-support</div><span class="panel-meta">MAESTRO · 7 layers mapped</span></div>
        <div class="attack-canvas">${graphSvg("threat")}${graphNode("user", "untrusted input", "external ticket", false)}${graphNode("agent", "agent runtime", "support-agent", false)}${graphNode("data", "restricted data", "customer DB", true)}${graphNode("model", "destination", "public model", true)}${graphNode("external", "outbound", "ticket reply", true)}<div class="graph-legend"><span class="legend-item"><i class="legend-line hot"></i>selected risk path</span><span class="legend-item"><i class="legend-line"></i>observed flow</span></div></div>
      </section>
      <aside class="threat-side">
        <section class="panel">
          <div class="panel-header"><div class="panel-title"><span class="mark">!</span>攻击路径</div><span class="panel-meta">3 paths</span></div>
          <div class="risk-list">${paths.map(path => `<div class="path-item ${path.id === selected.id ? "selected" : ""}" data-path-id="${path.id}"><div class="path-item-head"><strong>${path.title}</strong>${severityBadge(path.severity)}</div><p>${path.desc}</p><div class="path-step">${path.steps}</div></div>`).join("")}</div>
        </section>
        <section class="panel remediation"><h3>${selected.title}</h3><p class="subtle">${selected.attack}</p><div class="subhead">修复建议</div><ol><li>限制工具只访问当前任务关联资源</li><li>对敏感字段执行脱敏或删除</li><li>公共模型接收方启用阻断策略</li><li>保留一次可重放的决策证据</li></ol><button class="btn primary" style="margin-top:15px;width:100%" data-action="create-policy">生成策略草案</button></section>
      </aside>
    </div>`;
}

function renderPolicies() {
  const selected = policies.find(policy => policy.id === state.selectedPolicyId) || policies[0];
  if (!state.policyDraft || state.policyDraftPolicyId !== selected.id) {
    state.policyDraft = selected.yaml;
    state.policyDraftPolicyId = selected.id;
  }
  const validation = state.validationPolicyId === selected.id ? state.validationResult : null;
  const decision = state.decisionPolicyId === selected.id ? state.decisionPreview : null;
  const simulationSummary = state.simulationPolicyId === selected.id ? state.simulationSummary : "";
  return `
    ${pageHead("Guardrails / policy as code", "DLP 策略", "在发布前模拟策略，让每条阻断规则都能对应一个清晰的风险路径。", `${reportActions("策略报告")}<button class="btn" data-action="simulate">模拟执行</button><button class="btn primary" data-action="publish-policy">发布策略</button>`)}
    <div class="policy-layout">
      <section class="list-panel policy-list">
        <div class="list-panel-header"><strong>12 条策略</strong><span class="filter-pill">全部⌄</span></div>
        ${policies.map(policy => `<div class="entity-item ${policy.id === selected.id ? "selected" : ""}" data-policy-id="${policy.id}"><div class="entity-item-head"><strong>${policy.name}</strong>${policy.status === "published" ? '<span class="badge">已发布</span>' : '<span class="badge warn">草稿</span>'}</div><small>v${policy.version} · ${policy.scope}</small></div>`).join("")}
        <div class="empty">策略按 Agent、任务和环境隔离</div>
      </section>
      <section class="policy-editor">
        <div class="editor-head"><div><strong>${selected.name}</strong><div class="editor-status">${selected.mode} · v${selected.version}</div></div><div class="editor-actions"><button class="btn small" data-action="reset-policy">重置</button><button class="btn small" data-action="validate-policy">校验</button></div></div>
        <textarea class="code-editor" id="policy-editor" spellcheck="false" aria-label="策略编辑器">${escapeHtml(state.policyDraft)}</textarea>
        <div class="editor-footer"><span>YAML · agent.security/v1</span><span id="editor-state">${simulationSummary ? "最近一次模拟已完成" : "未修改"}</span></div>
        ${validation ? `<div class="validation-note ${validation.ok ? "ok" : "error"}"><strong>${validation.ok ? "校验通过" : "校验失败"}</strong><span>${escapeHtml(validation.summary)}${validation.affectedAssets?.length ? ` · 影响 ${escapeHtml(validation.affectedAssets.join(", "))}` : ""}</span></div>${renderValidationDiagnostics(validation)}` : ""}
        ${simulationSummary ? `<div class="simulation-note"><strong>模拟结果</strong><span>${escapeHtml(simulationSummary)}</span></div>` : ""}
        ${decision ? `<div class="decision-preview"><div class="subhead">运行时决策预览</div><div class="decision-grid"><div><label>请求</label><strong>${escapeHtml(decision.request.agentId)} · ${escapeHtml(decision.request.tool)}</strong><span>${escapeHtml(decision.request.destination)}</span></div><div><label>响应</label><strong>${decisionBadge(decision.response.decision)}</strong><span>${escapeHtml(decision.response.evidenceId)}</span></div></div><div class="chip-row">${decision.response.matchedRules.map(rule => `<span class="chip">${escapeHtml(rule)}</span>`).join("")}</div></div>` : ""}
      </section>
    </div>`;
}

function renderEvents() {
  const selected = events.find(event => event.id === state.selectedEventId) || events[0];
  return `
    ${pageHead("Runtime evidence / replay", "事件重放", "重建一次 Agent 调用，查看策略为什么允许、脱敏或阻断。", `${reportActions("事件证据")}<button class="btn primary" data-action="replay">重放事件</button>`)}
    <div class="events-layout">
      <section class="event-list">
        <div class="list-panel-header"><strong>17 个事件</strong><span class="filter-pill">近 24h⌄</span></div>
        ${events.map(event => `<div class="event-item ${event.id === selected.id ? "selected" : ""}" data-event-id="${event.id}"><div class="event-item-top"><strong>${event.title}</strong><time>${event.time}</time></div><span>${event.agent} · ${event.tool}</span><div style="margin-top:8px">${decisionBadge(event.decision)}</div></div>`).join("")}
        <div class="empty">展示最近高价值事件</div>
      </section>
      <section class="timeline">
        <div class="timeline-head"><div><h2>${selected.title}</h2><p>${selected.agent} → ${selected.tool} · ${selected.labels}</p></div>${decisionBadge(selected.decision)}</div>
        <div class="timeline-track">${selected.steps.map((step, index) => `<div class="timeline-item"><i class="timeline-dot ${index === selected.steps.length - 1 && selected.status === "blocked" ? "red" : ""}"></i><div class="timeline-copy"><strong>${step[1]}</strong><span>${step[2]}</span>${index === selected.steps.length - 1 ? `<div class="decision-box"><div><label>策略</label><strong>${selected.id === "evt-001" ? "support-agent-dlp-v3" : "release-control-v7"}</strong></div><div><label>决策</label><strong>${selected.decision === "redact" ? "部分允许 / 脱敏 / 阻断" : selected.decision === "approval" ? "等待人工审批" : "允许并记录"}</strong></div></div>` : ""}</div><time class="timeline-time">${step[0]}</time></div>`).join("")}</div>
      </section>
    </div>`;
}

function render() {
  viewLabel.textContent = viewLabels[state.activeView] || "总览";
  document.querySelectorAll(".nav-item[data-view]").forEach(button => button.classList.toggle("active", button.dataset.view === state.activeView));
  const views = { overview: renderOverview, agents: renderAgents, "threat-model": renderThreatModel, policies: renderPolicies, events: renderEvents };
  content.innerHTML = views[state.activeView]();
  bindInteractions();
}

function bindInteractions() {
  document.querySelectorAll(".nav-item[data-view]").forEach(button => {
    button.onclick = () => setState({ activeView: button.dataset.view });
  });
  document.querySelectorAll("[data-view-link]").forEach(button => {
    button.onclick = () => setState({ activeView: button.dataset.viewLink });
  });
  document.querySelectorAll("[data-agent-id]").forEach(item => {
    item.onclick = () => setState({ activeView: "agents", selectedAgentId: item.dataset.agentId });
  });
  document.querySelectorAll("[data-risk-id]").forEach(item => {
    item.onclick = () => setState({ activeView: "threat-model", selectedRiskId: item.dataset.riskId, selectedPathId: item.dataset.riskId.replace("risk", "path") });
  });
  document.querySelectorAll("[data-path-id]").forEach(item => {
    item.onclick = () => setState({ selectedPathId: item.dataset.pathId });
  });
  document.querySelectorAll("[data-policy-id]").forEach(item => {
    item.onclick = () => setState({ selectedPolicyId: item.dataset.policyId, policyDraft: "" });
  });
  document.querySelectorAll("[data-event-id]").forEach(item => {
    item.onclick = () => setState({ activeView: "events", selectedEventId: item.dataset.eventId });
  });
  document.querySelectorAll("[data-action]").forEach(button => {
    button.onclick = () => handleAction(button.dataset.action, button.dataset.reportFormat || "markdown").catch(error => {
      showToast(error.message || "Request failed");
    });
  });
  const editor = document.getElementById("policy-editor");
  if (editor) editor.addEventListener("input", event => {
    state.policyDraft = event.target.value;
    const label = document.getElementById("editor-state");
    if (label) label.textContent = "有未保存修改";
  });
  const search = document.getElementById("global-search");
  if (search) {
    search.value = state.searchQuery;
    search.oninput = event => {
      state.searchQuery = event.target.value;
      if (state.activeView === "agents") render();
      else renderSearchResults();
    };
    search.onfocus = renderSearchResults;
    search.onkeydown = event => {
      if (event.key === "Escape") {
        state.searchQuery = "";
        search.value = "";
        renderSearchResults();
      }
    };
  }
  document.querySelectorAll("[data-graph-node]").forEach(node => {
    node.onclick = () => handleGraphNode(node.dataset.graphNode);
  });
  renderSearchResults();
}

function handleGraphNode(nodeType) {
  const labels = {
    user: "外部输入节点已聚焦",
    agent: "Agent 运行时节点已聚焦",
    data: "敏感数据节点已聚焦",
    model: "公共模型接收方节点已聚焦",
    external: "外发回复节点已聚焦"
  };
  showToast(labels[nodeType] || "图谱节点已聚焦");
}

async function handleAction(action, reportFormat = "markdown") {
  const messages = {
    scan: "扫描已启动，发现 3 条需要复核的路径",
    "verify-path": "验证任务已加入队列",
    "create-policy": "已根据当前路径生成策略草案",
    simulate: "模拟完成，已生成运行时决策预览",
    "publish-policy": "策略已发布到 production",
    "validate-policy": "策略校验通过",
    "reset-policy": "策略编辑器已恢复到上次发布版本",
    replay: "事件重放完成"
  };
  if (action === "export-report") {
    const result = await apiClient.exportReport(viewLabels[state.activeView] || "report", reportFormat);
    showToast(`已导出 ${result.filename}`);
    return;
  }
  if (action === "scan") {
    const result = await apiClient.scan();
    showToast(`扫描完成，发现 ${result.openPaths} 条风险路径`);
    return;
  }
  if (action === "replay") {
    const selected = events.find(event => event.id === state.selectedEventId) || events[0];
    const result = await apiClient.replayEvent(selected);
    showToast(`事件重放完成，证据 ${result.evidenceId}`);
    return;
  }
  if (action === "reset-policy") {
    const selected = policies.find(policy => policy.id === state.selectedPolicyId) || policies[0];
    state.policyDraft = selected.yaml;
    state.validationResult = null;
    state.simulationSummary = "";
    state.decisionPreview = null;
    render();
  }
  if (action === "create-policy") {
    const path = paths.find(item => item.id === state.selectedPathId) || paths[0];
    const policyId = `${path.id}-dlp`;
    if (!policies.some(policy => policy.id === policyId)) {
      policies.unshift({
        id: policyId,
        name: `${path.id}-dlp`,
        version: 1,
        status: "draft",
        mode: "observe",
        scope: path.title,
        yaml: `apiVersion: agent.security/v1
kind: Policy
metadata:
  name: ${policyId}
spec:
  source_path: ${path.id}
  mode: observe
  deny:
    - data: customer_data
      destination: public_model
  transform:
    - data: customer.phone
      action: mask
  approval:
    - action: external_send`
      });
    }
    setState({ activeView: "policies", selectedPolicyId: policyId, policyDraft: "", policyDraftPolicyId: policyId, simulationSummary: "", simulationPolicyId: "", validationResult: null, decisionPreview: null });
    showToast(`已生成 ${policyId} 策略草案`);
    return;
  }
  if (action === "publish-policy") {
    const selected = policies.find(policy => policy.id === state.selectedPolicyId);
    if (selected) {
      const validation = await apiClient.validatePolicy(selected, state.policyDraft);
      state.validationResult = validation;
      state.validationPolicyId = selected.id;
      if (!validation.ok) {
        render();
        showToast("策略校验失败，发布已阻止");
        return;
      }
      await apiClient.publishPolicy(selected, state.policyDraft);
      state.validationResult = null;
      state.simulationSummary = "";
      state.decisionPreview = null;
      render();
    }
  }
  if (action === "validate-policy") {
    const selected = policies.find(policy => policy.id === state.selectedPolicyId) || policies[0];
    const result = await apiClient.validatePolicy(selected, state.policyDraft);
    state.validationResult = result;
    state.validationPolicyId = selected.id;
    render();
    showToast(result.ok ? "策略校验通过" : "策略校验失败，请补齐必填字段");
    return;
  }
  if (action === "simulate") {
    const selected = policies.find(policy => policy.id === state.selectedPolicyId) || policies[0];
    const result = await apiClient.simulatePolicy(selected, state.policyDraft);
    state.simulationSummary = result.summary;
    state.simulationPolicyId = selected.id;
    state.decisionPreview = result.decision;
    state.decisionPolicyId = selected.id;
    render();
  }
  showToast(messages[action] || "操作已完成");
}

document.addEventListener("keydown", event => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    document.getElementById("global-search")?.focus();
  }
});

window.addEventListener("hashchange", () => {
  const patch = readNavigationState();
  if (!Object.keys(patch).length) return;
  Object.assign(state, patch);
  render();
});

restoreNavigationState();
render();
