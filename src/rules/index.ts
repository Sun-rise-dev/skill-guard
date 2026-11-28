/**
 * 规则注册中心 — 汇总四大安全规则组并执行白名单过滤
 */

import type { AuditRule, Finding, RuleContext } from '../types.js';
import { credentialsRule } from './credentials.js';
import { evasionRule } from './evasion.js';
import { executionRule } from './execution.js';
import { networkRule } from './network.js';

/** 内置全部审计规则列表 */
export const ALL_RULES: AuditRule[] = [
  networkRule,
  executionRule,
  evasionRule,
  credentialsRule,
];

/** 对单个已解析目标运行全部规则，并应用 ignoreRules 白名单过滤 */
export function evaluateAllRules(ctx: RuleContext): {
  findings: Finding[];
  suppressedCount: number;
} {
  const rawFindings: Finding[] = [];
  for (const rule of ALL_RULES) {
    rawFindings.push(...rule.evaluate(ctx));
  }

  const ignoredSet = new Set(
    ctx.config.ignoreRules.map((id) => id.toUpperCase())
  );

  const findings: Finding[] = [];
  let suppressedCount = 0;

  for (const f of rawFindings) {
    if (ignoredSet.has(f.ruleId.toUpperCase())) {
      suppressedCount++;
      continue;
    }
    findings.push(f);
  }

  return { findings, suppressedCount };
}
