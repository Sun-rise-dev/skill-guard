/**
 * 规则共享辅助工具 — 提供域名提取、受信任域名过滤与按行匹配构造 Finding 的通用逻辑
 */
import type { Finding, ParsedSegment, RuleCategory, RuleContext, Severity } from '../types.js';
/** 提取文本中的所有 HTTP(S) 域名（小写去重） */
export declare function extractDomains(text: string): string[];
/** 判断域名是否命中受信任白名单（支持精确匹配与子域名后缀匹配） */
export declare function isTrustedDomain(domain: string, trustedList: string[]): boolean;
/** 过滤出不在白名单中的外部域名 */
export declare function getUntrustedDomains(domains: string[], trustedList: string[]): string[];
/** 截断过长的代码片段，保持报告整洁 */
export declare function trimSnippet(line: string, maxLen?: number): string;
/** 正则规则逐行匹配配置 */
export interface LinePatternSpec {
    ruleId: string;
    title: string;
    category: RuleCategory;
    severity: Severity;
    pattern: RegExp;
    message: string;
    /** 仅匹配的片段类型（默认匹配所有片段） */
    segmentTypes?: Array<ParsedSegment['segmentType']>;
    /** 若为 true，命中在示例上下文中时自动降级严重程度 */
    downgradeInExample?: boolean;
    /** 可选自定义过滤器，返回 false 则跳过本次命中 */
    predicate?: (line: string, domains: string[], ctx: RuleContext) => boolean;
}
/** 将以反斜杠续行的多行 Shell 命令折叠为逻辑单行，同时保留起始行号 */
export declare function foldContinuationLines(content: string, startLine: number, foldBackslash: boolean): Array<{
    text: string;
    lineNumber: number;
}>;
/** 在解析后的所有片段上按行执行一组正则规则，避免各规则文件重复编写循环逻辑 */
export declare function evaluateLinePatterns(ctx: RuleContext, specs: LinePatternSpec[]): Finding[];
