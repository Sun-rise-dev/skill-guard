/**
 * 敏感凭证规则组 — 检测对 SSH 密钥、云凭证、.env 文件及系统钥匙串的越权读取
 */
import type { AuditRule } from '../types.js';
export declare const credentialsRule: AuditRule;
