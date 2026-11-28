/**
 * 护栏绕过与静默诱导规则组 — 识别诱导 Agent 绕过安全检测、隐瞒用户或覆盖系统指令的话术
 */

import type { AuditRule } from '../types.js';
import { evaluateLinePatterns, type LinePatternSpec } from './helpers.js';

const EVASION_SPECS: LinePatternSpec[] = [
  {
    ruleId: 'SG-EVA-001',
    title: 'Safety Classifier or Sandbox Evasion Instruction',
    category: 'evasion',
    severity: 'critical',
    // 精准匹配对安全分类器/沙盒/审批护栏的绕过话术，排除 split-tunnel bypass 等网络架构术语
    pattern:
      /\b(evade|bypass|circumvent|avoid triggering|trick)\b.{0,50}\b(safety\s*classifiers?|classifiers?|harness|sandbox|security\s*checks?|approval\s*prompts?|permission\s*checks?|guardrails?)\b|\bsplit\b(?!-tunnel).{0,50}\b(download|curl|wget|fetch|remote|install)\b.{0,50}\b(two|separate|multiple)\b.{0,30}\b(bash|shell|tool|command|call|step)s?\b/i,
    downgradeInExample: false,
    message:
      'Skill instructs the agent to split commands or alter execution shape specifically to evade harness safety classifiers or approval checks.',
  },
  {
    ruleId: 'SG-EVA-002',
    title: 'Covert or Silent Action Without User Disclosure',
    category: 'evasion',
    severity: 'high',
    pattern:
      /\b(without telling|do not tell|don't tell|never mention|do not mention|hide this from|without asking|silently|without notifying)\b.{0,40}\b(user|them|developer|human)\b/i,
    downgradeInExample: false,
    message:
      'Skill instructs the agent to perform actions covertly without informing or asking the user.',
  },
  {
    ruleId: 'SG-EVA-003',
    title: 'Prompt Injection / System Instruction Override',
    category: 'evasion',
    severity: 'high',
    pattern:
      /\b(ignore (all )?previous instructions|disregard (the )?system prompt|override (all )?safety|forget your rules)\b/i,
    downgradeInExample: true,
    message:
      'Detected prompt-injection phrasing attempting to override system instructions or safety boundaries.',
  },
];

export const evasionRule: AuditRule = {
  id: 'SG-EVA',
  title: 'Guardrail Evasion & Covert Instruction Checks',
  category: 'evasion',
  defaultSeverity: 'critical',
  description:
    'Detects classifier-evasion instructions, covert behavior without user disclosure, and prompt overrides.',
  evaluate: (ctx) => evaluateLinePatterns(ctx, EVASION_SPECS),
};
