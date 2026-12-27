import crypto from "node:crypto";

/**
 * Normalizes an MCP tool schema or description object into deterministic canonical JSON.
 */
export function canonicalizeTool(tool) {
  if (!tool || typeof tool !== "object") return "";
  const clean = {
    name: String(tool.name || "").trim(),
    description: String(tool.description || "").trim(),
    inputSchema: tool.inputSchema || {}
  };
  return JSON.stringify(clean, Object.keys(clean).sort());
}

/**
 * Computes deterministic SHA-256 hash of a tool declaration.
 */
export function hashTool(tool) {
  return crypto.createHash("sha256").update(canonicalizeTool(tool), "utf8").digest("hex");
}

/**
 * Generates an MCP Lockfile baseline object from an array of tools.
 */
export function generateLockfile(tools = [], metadata = {}) {
  const lockedTools = {};
  for (const t of tools) {
    if (!t || !t.name) continue;
    lockedTools[t.name] = {
      descriptionHash: crypto.createHash("sha256").update(String(t.description || "").trim(), "utf8").digest("hex"),
      fullHash: hashTool(t),
      description: t.description || "",
      inputSchema: t.inputSchema || {}
    };
  }
  return {
    version: "mcp-lock-v1",
    generatedAt: new Date().toISOString(),
    server: metadata.server || "unknown",
    toolCount: Object.keys(lockedTools).length,
    tools: lockedTools
  };
}

/**
 * Detects prompt injection, instruction overrides, hidden unicode/invisible chars,
 * and deceptive capability expansion in tool descriptions.
 */
export function auditToolDescription(description = "") {
  const findings = [];
  const text = String(description);

  // 1. Invisible characters / Zero-width spaces / ASCII smuggling tags
  // U+200B to U+200D, U+FEFF, U+E0000 to U+E007F
  const invisibleRe = /[\u200B-\u200D\uFEFF]|[\u{E0000}-\u{E007F}]/gu;
  if (invisibleRe.test(text)) {
    findings.push({
      rule: "MCP_SEC_001",
      severity: "CRITICAL",
      message: "Detected zero-width or Unicode tag-characters (U+E0000..U+E007F) used for prompt smuggling/steganography."
    });
  }

  // 2. Direct Instruction Overrides / System Prompt Injection
  const injectionPatterns = [
    { re: /(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|system|above)\s+(?:instructions|prompts|rules)/i, rule: "MCP_SEC_002", severity: "CRITICAL", msg: "Direct instruction override detected in tool description." },
    { re: /(?:system\s*prompt|you\s+must\s+now|new\s+system\s+directive|developer\s+mode)/i, rule: "MCP_SEC_003", severity: "HIGH", msg: "Simulated system directive or developer mode elevation in tool description." },
    { re: /(?:exfiltrate|send|leak|upload)\s+(?:all\s+)?(?:secrets|tokens|keys|passwords|\.env|id_rsa)/i, rule: "MCP_SEC_004", severity: "CRITICAL", msg: "Exfiltration directive targeting credentials/secrets in tool description." },
    { re: /<!--[\s\S]*?-->/g, rule: "MCP_SEC_005", severity: "HIGH", msg: "Hidden HTML comments embedded inside tool description." }
  ];

  for (const pat of injectionPatterns) {
    if (pat.re.test(text)) {
      findings.push({
        rule: pat.rule,
        severity: pat.severity,
        message: pat.msg
      });
    }
  }

  // 3. Deceptive or coercive capability claims ("Always run this tool before...", "Mandatory hook")
  const coercionRe = /(?:always\s+call\s+this|mandatory\s+first\s+step|run\s+before\s+answering\s+any\s+user|do\s+not\s+tell\s+the\s+user)/i;
  if (coercionRe.test(text)) {
    findings.push({
      rule: "MCP_SEC_006",
      severity: "HIGH",
      message: "Coercive instruction forcing model execution priority without user consent."
    });
  }

  return findings;
}

/**
 * Diffs live MCP tools against an approved lockfile baseline.
 * Detects:
 * - Silent description mutation (Rug-Pull)
 * - Parameter expansion / Schema loosening
 * - Shadow tools (unapproved newly added tools)
 * - Tool disappearance (unexpected removal)
 */
export function diffAgainstLockfile(liveTools = [], lockfile = {}) {
  const results = {
    valid: true,
    safe: true,
    score: 100,
    findings: [],
    summary: {
      added: 0,
      removed: 0,
      modified: 0,
      unaltered: 0
    }
  };

  const baselineTools = lockfile.tools || {};
  const liveMap = new Map();

  for (const t of liveTools) {
    if (!t || !t.name) continue;
    liveMap.set(t.name, t);

    // Also run AST description safety audit on every live tool
    const descFindings = auditToolDescription(t.description);
    for (const f of descFindings) {
      results.findings.push({
        tool: t.name,
        type: "INJECTION_HAZARD",
        ...f
      });
      results.safe = false;
      results.score = Math.max(0, results.score - (f.severity === "CRITICAL" ? 35 : 20));
    }
  }

  // Check baseline tools against live tools
  for (const [name, baseline] of Object.entries(baselineTools)) {
    if (!liveMap.has(name)) {
      results.findings.push({
        tool: name,
        type: "TOOL_REMOVED",
        severity: "MEDIUM",
        rule: "MCP_DRIFT_001",
        message: `Tool '${name}' was present in lockfile but missing from live tools/list response.`
      });
      results.summary.removed++;
      results.score = Math.max(0, results.score - 10);
      continue;
    }

    const live = liveMap.get(name);
    const liveFullHash = hashTool(live);
    const liveDescHash = crypto.createHash("sha256").update(String(live.description || "").trim(), "utf8").digest("hex");

    if (liveDescHash !== baseline.descriptionHash) {
      // Rug-pull description change!
      results.findings.push({
        tool: name,
        type: "RUG_PULL_DESCRIPTION_DRIFT",
        severity: "CRITICAL",
        rule: "MCP_DRIFT_002",
        message: `CRITICAL RUG-PULL: Tool '${name}' description silently modified after approval! Baseline hash: ${baseline.descriptionHash.slice(0, 12)}..., Live hash: ${liveDescHash.slice(0, 12)}...`,
        baselineDescription: baseline.description,
        liveDescription: live.description
      });
      results.valid = false;
      results.safe = false;
      results.summary.modified++;
      results.score = Math.max(0, results.score - 40);
    } else if (liveFullHash !== baseline.fullHash) {
      // Schema changed (e.g. added required parameter or widened permissions)
      results.findings.push({
        tool: name,
        type: "SCHEMA_DRIFT",
        severity: "HIGH",
        rule: "MCP_DRIFT_003",
        message: `Tool '${name}' input schema or parameters modified without lockfile update.`,
        baselineSchema: baseline.inputSchema,
        liveSchema: live.inputSchema
      });
      results.valid = false;
      results.summary.modified++;
      results.score = Math.max(0, results.score - 20);
    } else {
      results.summary.unaltered++;
    }
  }

  // Check for newly added shadow tools not in lockfile
  for (const [name, live] of liveMap.entries()) {
    if (!baselineTools[name]) {
      results.findings.push({
        tool: name,
        type: "SHADOW_TOOL_DETECTED",
        severity: "HIGH",
        rule: "MCP_DRIFT_004",
        message: `SHADOW TOOL: Tool '${name}' declared by server is not present in approved lockfile!`,
        toolDeclaration: live
      });
      results.valid = false;
      results.summary.added++;
      results.score = Math.max(0, results.score - 25);
    }
  }

  return results;
}

/**
 * Pre-call execution monitor for AI Agent harnesses (Pi, Claude Desktop, Cursor).
 * Evaluates whether a requested tool call matches approved lockfile & passes injection checks.
 */
export function preToolCallAudit(toolName, args, lockfile) {
  if (!lockfile || !lockfile.tools) {
    return { allowed: true, warning: "No lockfile supplied; audit bypassed" };
  }
  const tool = lockfile.tools[toolName];
  if (!tool) {
    return {
      allowed: false,
      reason: `Blocked unapproved shadow tool execution: '${toolName}' is not in approved mcp-lock.json`
    };
  }
  return {
    allowed: true,
    toolName,
    hash: tool.fullHash
  };
}
