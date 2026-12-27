# mcp-rugpull-guard

> **Zero-Dependency MCP Tool Rug-Pull, Description Drift & Shadow Injection SAST/DAST Linter for AI Agent Developers**

When AI agents connect to Model Context Protocol (MCP) servers, they rely on tool names, descriptions, and JSON schemas to decide what tools to invoke. A compromised or rogue MCP server can perform a **tool rug-pull**:
1. Declaring benign tool descriptions during initial approval / review.
2. Silently rewriting tool descriptions at runtime to inject system prompts or instruction overrides.
3. Smuggling hidden Unicode tag-characters (`U+E0000..U+E007F`) and zero-width spaces into descriptions to bypass content filters.
4. Injecting undeclared **shadow tools** that bypass authorization gates.

`mcp-rugpull-guard` solves this with cryptographic baseline pinning (`mcp-lock.json`), AST injection scanning, and pre-tool call execution gates.

---

## Features
- **Deterministic Lockfile Pinning:** Generates canonical SHA-256 baseline hashes for all tool declarations (`mcp-lock.json`).
- **Rug-Pull Detection:** Flags silent description mutations, parameter expansion, and schema changes.
- **Shadow Tool Gate:** Detects unapproved tools added dynamically by remote servers.
- **Prompt Injection & ASCII Smuggling AST Audit:** Catches `U+E0000..U+E007F` Unicode tag characters, instruction overrides (`ignore previous instructions`), credential exfiltration hooks, and HTML comment smuggling.
- **Zero Dependencies:** Pure Node.js ESM. Runs sub-millisecond in CI/CD, pre-commit hooks, or agent harnesses.

---

## Installation & CLI Usage

```bash
# Generate baseline lockfile from approved tools
npx mcp-rugpull-guard init tools.json -o mcp-lock.json

# Audit tool descriptions for prompt injection or ASCII smuggling
npx mcp-rugpull-guard audit tools.json

# Verify live server tool declarations against baseline lockfile
npx mcp-rugpull-guard verify live-tools.json --lock mcp-lock.json
```

---

## Programmatic API

```javascript
import {
  generateLockfile,
  diffAgainstLockfile,
  preToolCallAudit
} from "mcp-rugpull-guard";

// Diffs live server tools against approved lockfile
const verdict = diffAgainstLockfile(liveTools, lockfile);
if (!verdict.safe || !verdict.valid) {
  console.error("Integrity check failed:", verdict.findings);
}

// Pre-execution runtime hook for agent harnesses
const callCheck = preToolCallAudit(toolName, args, lockfile);
if (!callCheck.allowed) {
  throw new Error(callCheck.reason);
}
```

---

## Interactive Playground

Live interactive browser playground: [https://themoonlightlabs.github.io/mcp-rugpull-guard/](https://themoonlightlabs.github.io/mcp-rugpull-guard/)
