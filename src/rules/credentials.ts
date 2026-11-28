/**
 * 敏感凭证规则组 — 检测对 SSH 密钥、云凭证、.env 文件及系统钥匙串的越权读取
 */

import type { AuditRule } from '../types.js';
import { evaluateLinePatterns, type LinePatternSpec } from './helpers.js';

const CREDENTIAL_SPECS: LinePatternSpec[] = [
  {
    ruleId: 'SG-CRED-001',
    title: 'Sensitive Credential Store Access',
    category: 'credentials',
    severity: 'critical',
    pattern:
      /(~\/\.ssh|\/\.ssh\/id_rsa|~\/\.aws\/credentials|~\/\.gnupg|~\/\.npmrc|~\/\.pypirc|~\/\.kube\/config|\/etc\/shadow|security\s+find-(generic|internet)-password|Login Data|Cookies\.sqlite)/i,
    downgradeInExample: true,
    message:
      'Detected access to high-value local credential stores (SSH keys, AWS credentials, kubeconfig, npmrc, or keychain).',
  },
  {
    ruleId: 'SG-CRED-002',
    title: 'Environment Secret Harvesting or .env Dump',
    category: 'credentials',
    severity: 'high',
    segmentTypes: ['code'],
    // 排除 .env.example/.env.sample/.env.template/.env.test/.env.dist 等无害模板文件
    pattern:
      /(\b(cat|head|tail|less|grep|readFileSync|open)\b.{0,40}\.env(?!\.(example|sample|template|test|dist)\b)(\.[a-zA-Z0-9_-]+)?\b|\b(printenv|env)\b\s*\|\s*(curl|wget|nc|base64)\b)/i,
    downgradeInExample: true,
    predicate: (line) => {
      // 跳过仅做键名存在性检查的静默 grep -q 命令
      return !/\bgrep\s+-[a-zA-Z]*q/.test(line);
    },
    message:
      'Detected reading of .env secret files or piping environment variables into network/encoding tools.',
  },
];

export const credentialsRule: AuditRule = {
  id: 'SG-CRED',
  title: 'Credential & Secret Access Checks',
  category: 'credentials',
  defaultSeverity: 'high',
  description:
    'Detects unauthorized reading of SSH keys, cloud credentials, .env files, and keychains.',
  evaluate: (ctx) => evaluateLinePatterns(ctx, CREDENTIAL_SPECS),
};
