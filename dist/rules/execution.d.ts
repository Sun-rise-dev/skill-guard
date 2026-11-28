/**
 * 执行安全规则组 — 检测 curl|bash 管道执行、未固定远程包执行与混淆代码执行
 */
import type { AuditRule } from '../types.js';
export declare const executionRule: AuditRule;
