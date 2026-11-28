/**
 * 权限清单与风险评分模块 — 聚合类似手机 App 的权限摘要，并计算 0-100 整体风险分
 */
import type { Finding, ParsedTarget, PermissionManifest, Severity } from './types.js';
/** 从所有已解析文件和发现项中汇总权限清单 */
export declare function buildPermissionManifest(parsedTargets: ParsedTarget[], findings: Finding[]): PermissionManifest;
/** 计算 0-100 风险评分及各级别统计计数 */
export declare function computeRiskSummary(findings: Finding[]): {
    riskScore: number;
    counts: Record<Severity, number>;
};
