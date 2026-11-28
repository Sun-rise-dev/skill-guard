/**
 * 配置管理模块 — 负责加载 .skillguardrc.json 白名单配置与严重程度比较工具
 */

import fs from 'node:fs';
import path from 'node:path';
import type { Severity, SkillGuardConfig } from './types.js';

/** 严重程度权重映射，用于阈值判断与排序 */
export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/** 严重程度降级顺序，当命中在纯文档示例上下文时使用 */
const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

/** 默认内置配置（零配置开箱即用） */
export const DEFAULT_CONFIG: SkillGuardConfig = {
  ignoreRules: [],
  // 默认放行常见的本地回环地址、文档占位域名和官方包仓库域名，减少误报
  trustedDomains: [
    'localhost',
    '127.0.0.1',
    '0.0.0.0',
    'example.com',
    'example.org',
    'example.net',
    'api.github.com',
    'github.com',
    'raw.githubusercontent.com',
    'registry.npmjs.org',
    'pypi.org',
    'your-domain.com',
    'yourdomain.com',
  ],
  // 默认跳过的构建产物与依赖目录
  ignorePaths: [
    'node_modules',
    '.git',
    'dist',
    'build',
    'coverage',
    '.next',
    '__pycache__',
    '.venv',
  ],
  failOn: 'high',
};

/** 比较两个严重程度：a >= b 返回 true */
export function isSeverityAtLeast(a: Severity, b: Severity): boolean {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b];
}

/** 将严重程度下调一级（最低降至 info），用于示例上下文降权 */
export function downgradeSeverity(severity: Severity, steps = 1): Severity {
  const idx = SEVERITY_ORDER.indexOf(severity);
  const nextIdx = Math.max(0, idx - steps);
  return SEVERITY_ORDER[nextIdx];
}

/** 克隆默认配置，防止各数组被调用方意外修改 */
function cloneDefaultConfig(): SkillGuardConfig {
  return {
    ...DEFAULT_CONFIG,
    ignoreRules: [...DEFAULT_CONFIG.ignoreRules],
    trustedDomains: [...DEFAULT_CONFIG.trustedDomains],
    ignorePaths: [...DEFAULT_CONFIG.ignorePaths],
  };
}

/** 从指定目录或自定义路径加载 .skillguardrc.json 配置并与默认值合并 */
export function loadConfig(
  searchRoot: string,
  customConfigPath?: string
): SkillGuardConfig {
  const configPath = customConfigPath
    ? path.resolve(customConfigPath)
    : path.join(path.resolve(searchRoot), '.skillguardrc.json');

  if (!fs.existsSync(configPath)) {
    return cloneDefaultConfig();
  }

  try {
    const raw = fs.readFileSync(configPath, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<SkillGuardConfig>;

    // 合并数组型配置，保留内置安全默认值并追加用户自定义项
    return {
      ignoreRules: Array.isArray(parsed.ignoreRules)
        ? parsed.ignoreRules.map((r) => r.toUpperCase())
        : [...DEFAULT_CONFIG.ignoreRules],
      trustedDomains: Array.isArray(parsed.trustedDomains)
        ? Array.from(
            new Set([
              ...DEFAULT_CONFIG.trustedDomains,
              ...parsed.trustedDomains.map((d) => d.toLowerCase()),
            ])
          )
        : [...DEFAULT_CONFIG.trustedDomains],
      ignorePaths: Array.isArray(parsed.ignorePaths)
        ? Array.from(new Set([...DEFAULT_CONFIG.ignorePaths, ...parsed.ignorePaths]))
        : [...DEFAULT_CONFIG.ignorePaths],
      failOn:
        parsed.failOn && parsed.failOn in SEVERITY_RANK
          ? parsed.failOn
          : DEFAULT_CONFIG.failOn,
    };
  } catch {
    // 配置文件解析异常时回退到默认配置，避免阻塞安全扫描
    return cloneDefaultConfig();
  }
}
