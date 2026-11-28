/**
 * 规则共享辅助工具 — 提供域名提取、受信任域名过滤与按行匹配构造 Finding 的通用逻辑
 */

import { downgradeSeverity } from '../config.js';
import type {
  Finding,
  ParsedSegment,
  RuleCategory,
  RuleContext,
  Severity,
} from '../types.js';

/** 提取文本中的所有 HTTP(S) 域名（小写去重） */
export function extractDomains(text: string): string[] {
  const matches = text.matchAll(/https?:\/\/([a-zA-Z0-9.-]+)(?::\d+)?/gi);
  const domains = new Set<string>();
  for (const m of matches) {
    const host = m[1].toLowerCase().replace(/\.+$/, '');
    if (host) {
      domains.add(host);
    }
  }
  return Array.from(domains);
}

/** 判断域名是否命中受信任白名单（支持精确匹配与子域名后缀匹配） */
export function isTrustedDomain(domain: string, trustedList: string[]): boolean {
  const lower = domain.toLowerCase();
  return trustedList.some((trusted) => {
    const t = trusted.toLowerCase();
    return lower === t || lower.endsWith(`.${t}`);
  });
}

/** 过滤出不在白名单中的外部域名 */
export function getUntrustedDomains(
  domains: string[],
  trustedList: string[]
): string[] {
  return domains.filter((d) => !isTrustedDomain(d, trustedList));
}

/** 截断过长的代码片段，保持报告整洁 */
export function trimSnippet(line: string, maxLen = 140): string {
  const clean = line.trim().replace(/\s+/g, ' ');
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 3)}...` : clean;
}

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
export function foldContinuationLines(
  content: string,
  startLine: number,
  foldBackslash: boolean
): Array<{ text: string; lineNumber: number }> {
  const rawLines = content.split(/\r?\n/);
  if (!foldBackslash) {
    return rawLines.map((text, idx) => ({
      text,
      lineNumber: startLine + idx,
    }));
  }

  const folded: Array<{ text: string; lineNumber: number }> = [];
  let acc = '';
  let accStartLine = startLine;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const hasContinuation = /\\\s*$/.test(raw);
    const cleaned = hasContinuation ? raw.replace(/\\\s*$/, ' ') : raw;

    if (!acc) {
      accStartLine = startLine + i;
      acc = cleaned;
    } else {
      acc += ' ' + cleaned.trimStart();
    }

    if (!hasContinuation) {
      folded.push({ text: acc, lineNumber: accStartLine });
      acc = '';
    }
  }

  if (acc) {
    folded.push({ text: acc, lineNumber: accStartLine });
  }

  return folded;
}

/** 在解析后的所有片段上按行执行一组正则规则，避免各规则文件重复编写循环逻辑 */
export function evaluateLinePatterns(
  ctx: RuleContext,
  specs: LinePatternSpec[]
): Finding[] {
  const findings: Finding[] = [];
  const { parsed } = ctx;

  for (const segment of parsed.segments) {
    // 非 JSON 代码块启用反斜杠续行折叠，准确捕获多行 curl 外泄及识别本地地址白名单
    const foldBackslash =
      segment.segmentType === 'code' && segment.language !== 'json';
    const logicalLines = foldContinuationLines(
      segment.content,
      segment.startLine,
      foldBackslash
    );

    for (const { text: lineText, lineNumber } of logicalLines) {
      if (!lineText.trim()) {
        continue;
      }

      const domains = extractDomains(lineText);

      for (const spec of specs) {
        if (
          spec.segmentTypes &&
          !spec.segmentTypes.includes(segment.segmentType)
        ) {
          continue;
        }

        // 重置全局正则游标，防止跨行状态污染
        spec.pattern.lastIndex = 0;
        if (!spec.pattern.test(lineText)) {
          continue;
        }

        if (spec.predicate && !spec.predicate(lineText, domains, ctx)) {
          continue;
        }

        const effectiveSeverity =
          spec.downgradeInExample && segment.isExampleContext
            ? downgradeSeverity(spec.severity, 2)
            : spec.severity;

        findings.push({
          ruleId: spec.ruleId,
          title: spec.title,
          category: spec.category,
          severity: effectiveSeverity,
          baseSeverity: spec.severity,
          filePath: parsed.target.displayPath,
          line: lineNumber,
          snippet: trimSnippet(lineText),
          message: spec.message,
          domains,
          inExampleContext: segment.isExampleContext,
        });
      }
    }
  }

  return findings;
}
