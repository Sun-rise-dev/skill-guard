/**
 * 扫描编排器 — 串联目标发现、文件解析、规则审计、权限聚合与结果统计
 */
import type { ScanResult, SkillGuardConfig } from './types.js';
/** 扫描入口参数 */
export interface ScanOptions {
    /** 要扫描的目录或文件路径列表 */
    targets: string[];
    /** 是否扫描本机全局 Agent 技能目录 */
    global?: boolean;
    /** 自定义 .skillguardrc.json 路径 */
    configPath?: string;
    /** 可选直接传入配置对象（便于测试） */
    configOverride?: SkillGuardConfig;
}
/** 执行完整静态安全审计并返回结构化结果 */
export declare function runScan(options: ScanOptions): ScanResult;
