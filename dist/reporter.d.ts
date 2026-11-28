/**
 * 报告输出模块 — 支持终端彩色权限清单报告、JSON 格式以及 GitHub Actions 注解格式
 */
import type { ScanResult } from './types.js';
/** 渲染终端可读的权限清单与审计报告 */
export declare function formatTextReport(result: ScanResult, useColor?: boolean): string;
/** 渲染 GitHub Actions PR 行内注解格式 */
export declare function formatGithubReport(result: ScanResult): string;
/** 渲染结构化 JSON 报告 */
export declare function formatJsonReport(result: ScanResult): string;
