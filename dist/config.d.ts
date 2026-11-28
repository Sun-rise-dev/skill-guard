/**
 * 配置管理模块 — 负责加载 .skillguardrc.json 白名单配置与严重程度比较工具
 */
import type { Severity, SkillGuardConfig } from './types.js';
/** 严重程度权重映射，用于阈值判断与排序 */
export declare const SEVERITY_RANK: Record<Severity, number>;
/** 默认内置配置（零配置开箱即用） */
export declare const DEFAULT_CONFIG: SkillGuardConfig;
/** 比较两个严重程度：a >= b 返回 true */
export declare function isSeverityAtLeast(a: Severity, b: Severity): boolean;
/** 将严重程度下调一级（最低降至 info），用于示例上下文降权 */
export declare function downgradeSeverity(severity: Severity, steps?: number): Severity;
/** 从指定目录或自定义路径加载 .skillguardrc.json 配置并与默认值合并 */
export declare function loadConfig(searchRoot: string, customConfigPath?: string): SkillGuardConfig;
