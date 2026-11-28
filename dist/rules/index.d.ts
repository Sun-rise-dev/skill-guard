/**
 * 规则注册中心 — 汇总四大安全规则组并执行白名单过滤
 */
import type { AuditRule, Finding, RuleContext } from '../types.js';
/** 内置全部审计规则列表 */
export declare const ALL_RULES: AuditRule[];
/** 对单个已解析目标运行全部规则，并应用 ignoreRules 白名单过滤 */
export declare function evaluateAllRules(ctx: RuleContext): {
    findings: Finding[];
    suppressedCount: number;
};
