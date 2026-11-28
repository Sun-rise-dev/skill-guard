/**
 * 文件解析器 — 提取 Markdown 代码块/正文、上下文标记以及 MCP JSON 配置结构
 */
import type { DiscoveredTarget, ParsedTarget } from './types.js';
/** 解析单个目标文件为统一结构，供规则引擎审计 */
export declare function parseTarget(target: DiscoveredTarget): ParsedTarget;
