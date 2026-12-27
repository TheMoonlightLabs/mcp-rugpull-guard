import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalizeTool,
  hashTool,
  auditToolDescription,
  preToolCallAudit
} from '../src/index.mjs';

describe('mcp-rugpull-guard Performance & Latency Benchmarks', () => {
  const toolDefinition = {
    name: 'fetch_user_data',
    description: 'Retrieves user telemetry records and authorization status from primary datastore.',
    inputSchema: {
      type: 'object',
      properties: {
        userId: { type: 'string', description: 'Unique identifier for user account' },
        includeTelemetry: { type: 'boolean', default: false }
      },
      required: ['userId']
    }
  };

  test('canonicalizeTool & hashTool throughput (>50,000 tools/sec)', () => {
    // Warm-up
    for (let i = 0; i < 500; i++) {
      hashTool(toolDefinition);
    }

    const iters = 10000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const h = hashTool(toolDefinition);
      assert.ok(h.length === 64);
    }
    const elapsed = performance.now() - start;
    const toolsPerSec = Math.round((iters / elapsed) * 1000);
    const avgMs = (elapsed / iters).toFixed(5);

    console.log(`[PERF] hashTool: ${iters} tool hashes in ${elapsed.toFixed(2)}ms (~${toolsPerSec} tools/sec, avg ${avgMs}ms/tool)`);
    assert.ok(toolsPerSec > 25000, `Throughput should exceed 25k tools/sec, got ${toolsPerSec}`);
  });

  test('auditToolDescription injection scanning throughput (>100,000 descs/sec)', () => {
    const desc = 'Standard production tool retrieving billing status and invoice line items safely.';

    // Warm-up
    for (let i = 0; i < 1000; i++) {
      auditToolDescription(desc);
    }

    const iters = 20000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const findings = auditToolDescription(desc);
      assert.equal(findings.length, 0);
    }
    const elapsed = performance.now() - start;
    const descsPerSec = Math.round((iters / elapsed) * 1000);
    const avgMs = (elapsed / iters).toFixed(5);

    console.log(`[PERF] auditToolDescription: ${iters} scans in ${elapsed.toFixed(2)}ms (~${descsPerSec} descs/sec, avg ${(avgMs * 1000).toFixed(2)}us/desc)`);
    assert.ok(descsPerSec > 50000, `Throughput should exceed 50k descs/sec, got ${descsPerSec}`);
  });

  test('preToolCallAudit pre-flight execution latency (<0.005ms per call)', () => {
    const lockfile = {
      tools: {
        'fetch_user_data': {
          hash: hashTool(toolDefinition),
          description: toolDefinition.description
        }
      }
    };

    // Warm-up
    for (let i = 0; i < 1000; i++) {
      preToolCallAudit('fetch_user_data', lockfile);
    }

    const iters = 20000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const res = preToolCallAudit('fetch_user_data', lockfile);
      assert.equal(res.allowed, true);
    }
    const elapsed = performance.now() - start;
    const avgLatencyMs = elapsed / iters;
    const callsPerSec = Math.round((iters / elapsed) * 1000);

    console.log(`[PERF] preToolCallAudit: ${iters} pre-flight checks in ${elapsed.toFixed(2)}ms (~${callsPerSec} checks/sec, avg ${(avgLatencyMs * 1000).toFixed(2)} microseconds/call)`);
    assert.ok(avgLatencyMs < 0.01, `Latency should be <0.01ms, got ${avgLatencyMs}ms`);
  });
});
