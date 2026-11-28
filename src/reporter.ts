/**
 * 报告输出模块 — 支持终端彩色权限清单报告、JSON 格式以及 GitHub Actions 注解格式
 */

import { SEVERITY_RANK } from './config.js';
import type { Finding, ScanResult, Severity } from './types.js';

/** ANSI 终端颜色控制码（零外部依赖实现） */
const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
};

/** 包装 ANSI 颜色，若禁用颜色则原样返回 */
function paint(text: string, color: string, useColor: boolean): string {
  return useColor ? `${color}${text}${ANSI.reset}` : text;
}

/** 为不同严重级别匹配醒目的徽章样式 */
function formatSeverityBadge(severity: Severity, useColor: boolean): string {
  const label = severity.toUpperCase().padEnd(8);
  switch (severity) {
    case 'critical':
      return paint(label, `${ANSI.bold}${ANSI.red}`, useColor);
    case 'high':
      return paint(label, ANSI.red, useColor);
    case 'medium':
      return paint(label, ANSI.yellow, useColor);
    case 'low':
      return paint(label, ANSI.cyan, useColor);
    case 'info':
      return paint(label, ANSI.dim, useColor);
  }
}

/** 按严重程度从高到低排序发现项 */
function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const diff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (diff !== 0) {
      return diff;
    }
    return a.filePath.localeCompare(b.filePath) || a.line - b.line;
  });
}

/** 渲染终端可读的权限清单与审计报告 */
export function formatTextReport(
  result: ScanResult,
  useColor = process.stdout.isTTY ?? false
): string {
  const lines: string[] = [];

  lines.push('');
  lines.push(
    paint('  skill-guard ', `${ANSI.bold}${ANSI.cyan}`, useColor) +
      paint('Static Security Audit & Permission Manifest', ANSI.bold, useColor)
  );
  lines.push(
    paint(
      `  Scanned ${result.totalFiles} file(s) in ${result.durationMs}ms`,
      ANSI.dim,
      useColor
    )
  );
  lines.push('');

  // 权限清单区块：让用户一眼看清该批技能请求了哪些系统能力
  lines.push(paint('  Permission Manifest', ANSI.bold, useColor));
  lines.push(
    `  ├─ Network Domains : ${
      result.permissions.networkDomains.length > 0
        ? result.permissions.networkDomains.join(', ')
        : paint('none', ANSI.green, useColor)
    }`
  );
  lines.push(
    `  ├─ Shell / Tools   : ${
      result.permissions.shellCommands.length > 0
        ? result.permissions.shellCommands.join(', ')
        : paint('none', ANSI.green, useColor)
    }`
  );
  lines.push(
    `  ├─ Sensitive Paths : ${
      result.permissions.sensitivePaths.length > 0
        ? paint(result.permissions.sensitivePaths.join(', '), ANSI.yellow, useColor)
        : paint('none', ANSI.green, useColor)
    }`
  );
  lines.push(
    `  └─ MCP Servers     : ${
      result.permissions.mcpServers.length > 0
        ? result.permissions.mcpServers.join(', ')
        : paint('none', ANSI.dim, useColor)
    }`
  );
  lines.push('');

  const sorted = sortFindings(result.findings);
  if (sorted.length === 0) {
    lines.push(
      paint('  PASS  No security issues detected.', `${ANSI.bold}${ANSI.green}`, useColor)
    );
  } else {
    lines.push(
      paint(`  Findings (${sorted.length})`, ANSI.bold, useColor) +
        (result.suppressedCount > 0
          ? paint(`  (${result.suppressedCount} suppressed by config)`, ANSI.dim, useColor)
          : '')
    );
    lines.push('');

    for (const f of sorted) {
      const badge = formatSeverityBadge(f.severity, useColor);
      const loc = paint(`${f.filePath}:${f.line}`, ANSI.bold, useColor);
      const ctxTag = f.inExampleContext
        ? paint(' [example-context]', ANSI.dim, useColor)
        : '';

      lines.push(`  ${badge} ${paint(f.ruleId, ANSI.magenta, useColor)}  ${loc}${ctxTag}`);
      lines.push(`           ${f.title}`);
      lines.push(`           ${paint(`> ${f.snippet}`, ANSI.dim, useColor)}`);
      lines.push(`           ${f.message}`);
      lines.push('');
    }
  }

  const scoreColor =
    result.riskScore >= 50
      ? ANSI.red
      : result.riskScore >= 15
        ? ANSI.yellow
        : ANSI.green;

  lines.push(
    `  Summary: Risk Score ${paint(`${result.riskScore}/100`, `${ANSI.bold}${scoreColor}`, useColor)}  |  ` +
      `critical=${result.counts.critical} high=${result.counts.high} medium=${result.counts.medium} low=${result.counts.low} info=${result.counts.info}`
  );
  lines.push('');

  return lines.join('\n');
}

/** 渲染 GitHub Actions PR 行内注解格式 */
export function formatGithubReport(result: ScanResult): string {
  const lines: string[] = [];
  for (const f of sortFindings(result.findings)) {
    const level =
      f.severity === 'critical' || f.severity === 'high'
        ? 'error'
        : f.severity === 'medium'
          ? 'warning'
          : 'notice';
    lines.push(
      `::${level} file=${f.filePath},line=${f.line},title=${f.ruleId} ${f.title}::${f.message}`
    );
  }
  return lines.join('\n');
}

/** 渲染结构化 JSON 报告 */
export function formatJsonReport(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}
