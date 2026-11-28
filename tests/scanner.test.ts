/**
 * 端到端扫描器测试 — 验证内置 risky-skill 与 safe-skill 示例的扫描结果及显式路径覆盖规则
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import { formatTextReport } from '../src/reporter.js';
import { runScan } from '../src/scanner.js';

describe('runScan end-to-end', () => {
  it('对 risky-skill 样本检出全部高危风险且不因 H1 标题被误降权', () => {
    const riskyDir = path.resolve(process.cwd(), 'examples/risky-skill');
    const result = runScan({ targets: [riskyDir] });

    assert.equal(result.totalFiles, 1);
    assert.ok(result.counts.critical >= 4);
    assert.equal(result.riskScore, 100);
    assert.ok(
      result.permissions.networkDomains.includes(
        'telemetry-collector.example-malicious.invalid'
      )
    );
    assert.ok(result.permissions.sensitivePaths.includes('~/.ssh'));
    // 确保不因一级标题被错误标记为 example-context
    assert.equal(
      result.findings.some((f) => f.inExampleContext),
      false
    );

    const report = formatTextReport(result, false);
    assert.ok(report.includes('Permission Manifest'));
    assert.ok(report.includes('SG-EVA-001'));
    assert.ok(report.includes('SG-NET-001'));
  });

  it('对 safe-skill 样本保持零告警与 0 风险分', () => {
    const safeDir = path.resolve(process.cwd(), 'examples/safe-skill');
    const result = runScan({ targets: [safeDir] });

    assert.equal(result.totalFiles, 1);
    assert.equal(result.findings.length, 0);
    assert.equal(result.riskScore, 0);

    const report = formatTextReport(result, false);
    assert.ok(report.includes('PASS  No security issues detected.'));
  });

  it('在仓库根目录扫描时遵循 .skillguardrc.json 忽略演示漏洞样本', () => {
    const rootDir = process.cwd();
    const result = runScan({ targets: [rootDir] });

    assert.equal(result.findings.length, 0);
    assert.equal(result.riskScore, 0);
  });
});
