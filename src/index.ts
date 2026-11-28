/**
 * 库主入口 — 对外导出核心扫描函数、规则与类型定义，方便编程集成
 */

export { DEFAULT_CONFIG, isSeverityAtLeast, loadConfig } from './config.js';
export { discoverTargets, getGlobalSkillRoots } from './discovery.js';
export { parseTarget } from './parser.js';
export { formatGithubReport, formatJsonReport, formatTextReport } from './reporter.js';
export { ALL_RULES, evaluateAllRules } from './rules/index.js';
export { runScan, type ScanOptions } from './scanner.js';
export type * from './types.js';
