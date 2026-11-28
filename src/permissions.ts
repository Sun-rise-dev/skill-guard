/**
 * 权限清单与风险评分模块 — 聚合类似手机 App 的权限摘要，并计算 0-100 整体风险分
 */

import type {
  Finding,
  ParsedTarget,
  PermissionManifest,
  Severity,
} from './types.js';
import { extractDomains } from './rules/helpers.js';

/** 敏感路径提取正则，排除 .env.example 等模板文件，用于汇总文件读取权限 */
const SENSITIVE_PATH_REGEX =
  /(~\/\.ssh|~\/\.aws|~\/\.gnupg|~\/\.npmrc|~\/\.pypirc|~\/\.kube\/config|\/etc\/shadow|\.env(?!\.(example|sample|template|test|dist)\b)(?:\.[a-zA-Z0-9_-]+)?|Login Data|Cookies\.sqlite)/gi;

/** Shell 执行特征提取正则 */
const SHELL_TOOL_REGEX =
  /\b(bash|sh|zsh|powershell|pwsh|curl|wget|npx|uvx|pipx|eval|exec|iex)\b/gi;

/** 各严重级别对应的风险分权重 */
const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 1,
  low: 5,
  medium: 15,
  high: 30,
  critical: 50,
};

/** 从所有已解析文件和发现项中汇总权限清单 */
export function buildPermissionManifest(
  parsedTargets: ParsedTarget[],
  findings: Finding[]
): PermissionManifest {
  const networkDomains = new Set<string>();
  const sensitivePaths = new Set<string>();
  const shellCommands = new Set<string>();
  const mcpServers = new Set<string>();

  for (const parsed of parsedTargets) {
    for (const srv of parsed.mcpServers) {
      mcpServers.add(srv.name);
      if (srv.url) {
        try {
          networkDomains.add(new URL(srv.url).hostname.toLowerCase());
        } catch {
          // 忽略非标准 URL 字符串
        }
      }
    }

    // 仅从代码块和配置段提取外联域名与 Shell 命令，避免纯正文里的常规链接污染权限清单
    for (const seg of parsed.segments) {
      if (seg.segmentType === 'prose') {
        continue;
      }
      for (const domain of extractDomains(seg.content)) {
        networkDomains.add(domain);
      }
      for (const match of seg.content.matchAll(SHELL_TOOL_REGEX)) {
        shellCommands.add(match[1].toLowerCase());
      }
      for (const match of seg.content.matchAll(SENSITIVE_PATH_REGEX)) {
        sensitivePaths.add(match[1]);
      }
    }
  }

  for (const f of findings) {
    for (const d of f.domains) {
      networkDomains.add(d);
    }
  }

  return {
    networkDomains: Array.from(networkDomains).sort(),
    sensitivePaths: Array.from(sensitivePaths).sort(),
    shellCommands: Array.from(shellCommands).sort(),
    mcpServers: Array.from(mcpServers).sort(),
  };
}

/** 计算 0-100 风险评分及各级别统计计数 */
export function computeRiskSummary(findings: Finding[]): {
  riskScore: number;
  counts: Record<Severity, number>;
} {
  const counts: Record<Severity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };

  let rawScore = 0;
  for (const f of findings) {
    counts[f.severity]++;
    rawScore += SEVERITY_WEIGHT[f.severity];
  }

  return {
    riskScore: Math.min(100, rawScore),
    counts,
  };
}
