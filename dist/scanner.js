/**
 * 扫描编排器 — 串联目标发现、文件解析、规则审计、权限聚合与结果统计
 */
import { loadConfig } from './config.js';
import { discoverTargets, getGlobalSkillRoots } from './discovery.js';
import { parseTarget } from './parser.js';
import { buildPermissionManifest, computeRiskSummary } from './permissions.js';
import { evaluateAllRules } from './rules/index.js';
/** 执行完整静态安全审计并返回结构化结果 */
export function runScan(options) {
    const startedAt = Date.now();
    const roots = [...options.targets];
    if (options.global) {
        roots.push(...getGlobalSkillRoots());
    }
    const primaryRoot = roots[0] ?? '.';
    const config = options.configOverride ?? loadConfig(primaryRoot, options.configPath);
    const discovered = discoverTargets(roots, config);
    const parsedTargets = [];
    const allFindings = [];
    let suppressedCount = 0;
    for (const target of discovered) {
        const parsed = parseTarget(target);
        parsedTargets.push(parsed);
        const evaluated = evaluateAllRules({ parsed, config });
        allFindings.push(...evaluated.findings);
        suppressedCount += evaluated.suppressedCount;
    }
    const permissions = buildPermissionManifest(parsedTargets, allFindings);
    const { riskScore, counts } = computeRiskSummary(allFindings);
    return {
        scannedRoots: roots,
        totalFiles: discovered.length,
        permissions,
        findings: allFindings,
        suppressedCount,
        riskScore,
        counts,
        durationMs: Date.now() - startedAt,
    };
}
