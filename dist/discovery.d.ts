/**
 * 目标发现模块 — 自动扫描本地项目或本机全局 Agent 目录中的 Skill、Rules 与 MCP 配置
 */
import type { DiscoveredTarget, SkillGuardConfig } from './types.js';
/** 获取本机常见的全局 Agent 技能与配置根目录（仅返回实际存在的路径） */
export declare function getGlobalSkillRoots(): string[];
/** 递归发现给定根目录列表下的所有待审计目标文件 */
export declare function discoverTargets(roots: string[], config: SkillGuardConfig): DiscoveredTarget[];
