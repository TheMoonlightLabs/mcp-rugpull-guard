#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  generateLockfile,
  diffAgainstLockfile,
  auditToolDescription
} from "../src/index.mjs";

const args = process.argv.slice(2);
const command = args[0];

function printHelp() {
  console.log(`
mcp-rugpull-guard — Zero-dependency MCP Rug-Pull & Shadow Injection SAST/DAST Linter

Usage:
  mcp-rugpull-guard init <tools.json> [-o mcp-lock.json]
    Generate a cryptographic baseline lockfile from an approved tools list.

  mcp-rugpull-guard audit <tools.json>
    Scan tool descriptions and schemas for prompt-injections, Unicode tag characters,
    and instruction overrides.

  mcp-rugpull-guard verify <tools.json> [--lock mcp-lock.json]
    Verify live tools against approved mcp-lock.json. Flags silent description mutations
    (rug-pulls), schema widening, and undeclared shadow tools.
`);
}

if (!command || command === "--help" || command === "-h") {
  printHelp();
  process.exit(0);
}

try {
  if (command === "init") {
    const file = args[1];
    if (!file) {
      console.error("Error: Path to tools JSON required.");
      process.exit(1);
    }
    const tools = JSON.parse(fs.readFileSync(file, "utf8"));
    const toolList = Array.isArray(tools) ? tools : (tools.tools || []);
    const outIndex = args.indexOf("-o");
    const outFile = outIndex !== -1 ? args[outIndex + 1] : "mcp-lock.json";

    const lock = generateLockfile(toolList, { server: path.basename(file, ".json") });
    fs.writeFileSync(outFile, JSON.stringify(lock, null, 2));
    console.log(`[+] Generated baseline lockfile with ${lock.toolCount} tools -> ${outFile}`);
  } else if (command === "audit") {
    const file = args[1];
    if (!file) {
      console.error("Error: Path to tools JSON required.");
      process.exit(1);
    }
    const tools = JSON.parse(fs.readFileSync(file, "utf8"));
    const toolList = Array.isArray(tools) ? tools : (tools.tools || []);
    let violations = 0;
    for (const t of toolList) {
      const findings = auditToolDescription(t.description);
      if (findings.length > 0) {
        violations += findings.length;
        console.log(`[!] Security Finding in tool '${t.name}':`);
        for (const f of findings) {
          console.log(`    - [${f.severity}] (${f.rule}) ${f.message}`);
        }
      }
    }
    if (violations === 0) {
      console.log(`[+] Audit passed: All ${toolList.length} tools clean of known prompt-injection vectors.`);
    } else {
      process.exit(1);
    }
  } else if (command === "verify") {
    const file = args[1];
    const lockIndex = args.indexOf("--lock");
    const lockFile = lockIndex !== -1 ? args[lockIndex + 1] : "mcp-lock.json";
    if (!file || !fs.existsSync(lockFile)) {
      console.error(`Error: tools file and valid --lock file (${lockFile}) required.`);
      process.exit(1);
    }
    const tools = JSON.parse(fs.readFileSync(file, "utf8"));
    const toolList = Array.isArray(tools) ? tools : (tools.tools || []);
    const lock = JSON.parse(fs.readFileSync(lockFile, "utf8"));

    const result = diffAgainstLockfile(toolList, lock);
    console.log(`[+] Verification Score: ${result.score}/100 | Safe: ${result.safe} | Valid: ${result.valid}`);
    console.log(`    Unaltered: ${result.summary.unaltered} | Modified: ${result.summary.modified} | Added: ${result.summary.added} | Removed: ${result.summary.removed}`);

    if (result.findings.length > 0) {
      console.log("\nFindings:");
      for (const f of result.findings) {
        console.log(`  - [${f.severity}] ${f.rule} (${f.type}) on tool '${f.tool}': ${f.message}`);
      }
      if (!result.safe || !result.valid) {
        process.exit(1);
      }
    }
  } else {
    printHelp();
    process.exit(1);
  }
} catch (err) {
  console.error("Execution error:", err.message);
  process.exit(1);
}
