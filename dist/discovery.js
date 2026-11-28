/**
 * 目标发现模块 — 自动扫描本地项目或本机全局 Agent 目录中的 Skill、Rules 与 MCP 配置
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
/** 支持扫描的脚本扩展名 */
const SCRIPT_EXTENSIONS = new Set([
    '.sh',
    '.bash',
    '.ps1',
    '.py',
    '.js',
    '.ts',
    '.mjs',
    '.cjs',
]);
/** 常见的 Agent 规则文件名（小写匹配） */
const AGENT_RULE_FILES = new Set([
    '.cursorrules',
    'agents.md',
    'claude.md',
    'gemini.md',
]);
/** 常见的 MCP 配置文件名（小写匹配） */
const MCP_CONFIG_FILES = new Set([
    'mcp.json',
    '.mcp.json',
    'mcp_config.json',
    'claude_desktop_config.json',
]);
/** 判断路径是否命中了配置中的忽略目录或模式 */
function isIgnoredPath(fullPath, config) {
    const normalized = fullPath.replace(/\\/g, '/').toLowerCase();
    return config.ignorePaths.some((pattern) => {
        const clean = pattern.replace(/\\/g, '/').toLowerCase();
        return (normalized.includes(`/${clean}/`) ||
            normalized.endsWith(`/${clean}`) ||
            path.basename(normalized) === clean);
    });
}
/** 判断一个目录是否属于 Skill / Rules / Plugin 生态目录，从而决定是否审计其中的脚本 */
function isAgentContextDir(dirPath) {
    const normalized = dirPath.replace(/\\/g, '/').toLowerCase();
    if (normalized.includes('/skills/') ||
        normalized.endsWith('/skills') ||
        normalized.includes('/.cursor/') ||
        normalized.includes('/.claude/') ||
        normalized.includes('/.agents/') ||
        normalized.includes('/.codex/')) {
        return true;
    }
    // 如果当前目录或其父目录直接包含 SKILL.md，也视为技能附属脚本目录
    if (fs.existsSync(path.join(dirPath, 'SKILL.md')) ||
        fs.existsSync(path.join(dirPath, 'skill.md'))) {
        return true;
    }
    const parentDir = path.dirname(dirPath);
    return (fs.existsSync(path.join(parentDir, 'SKILL.md')) ||
        fs.existsSync(path.join(parentDir, 'skill.md')));
}
/** 根据文件名与所在上下文分类目标文件 */
function classifyFile(filePath, explicitFileTarget) {
    const base = path.basename(filePath).toLowerCase();
    const ext = path.extname(base);
    if (base === 'skill.md') {
        return 'skill-markdown';
    }
    if (AGENT_RULE_FILES.has(base) || ext === '.mdc') {
        return 'agent-rules';
    }
    if (MCP_CONFIG_FILES.has(base)) {
        return 'mcp-config';
    }
    // 脚本文件仅在用户显式指定该文件，或位于 Skill/Agent 目录树下时纳入审计
    if (SCRIPT_EXTENSIONS.has(ext)) {
        if (explicitFileTarget || isAgentContextDir(path.dirname(filePath))) {
            return 'script';
        }
    }
    return null;
}
/** 从文件路径提取可读的技能包或模块名 */
function inferPackageName(filePath, rootDir) {
    const rel = path.relative(rootDir, filePath).replace(/\\/g, '/');
    const parts = rel.split('/').filter(Boolean);
    if (parts.length >= 2) {
        return parts[parts.length - 2];
    }
    return path.basename(path.dirname(filePath));
}
/** 获取本机常见的全局 Agent 技能与配置根目录（仅返回实际存在的路径） */
export function getGlobalSkillRoots() {
    const home = os.homedir();
    const candidates = [
        path.join(home, '.agents', 'skills'),
        path.join(home, '.claude', 'skills'),
        path.join(home, '.claude', 'mcp.json'),
        path.join(home, '.cursor', 'rules'),
        path.join(home, '.cursor', 'mcp.json'),
        path.join(home, '.codex', 'skills'),
        path.join(home, '.gemini', 'antigravity', 'builtin', 'skills'),
        path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
        path.join(home, '.gemini', 'config', 'plugins'),
        path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'),
        path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    ];
    return candidates.filter((p) => fs.existsSync(p));
}
/** 统一格式化用于报告展示的文件路径：多根目录/全局扫描时保留 ~/ 前缀或完整路径 */
function formatDisplayPath(filePath, absRoot, multiRoot) {
    if (multiRoot) {
        const home = os.homedir();
        const relFromHome = path.relative(home, filePath);
        if (relFromHome &&
            !relFromHome.startsWith('..') &&
            !path.isAbsolute(relFromHome)) {
            return `~/${relFromHome.replace(/\\/g, '/')}`;
        }
        return filePath.replace(/\\/g, '/');
    }
    if (absRoot === filePath) {
        return path.basename(filePath);
    }
    return path.relative(absRoot, filePath).replace(/\\/g, '/') || path.basename(filePath);
}
/** 递归发现给定根目录列表下的所有待审计目标文件 */
export function discoverTargets(roots, config) {
    const results = [];
    const seen = new Set();
    const multiRoot = roots.length > 1;
    for (const rawRoot of roots) {
        const absRoot = path.resolve(rawRoot);
        if (!fs.existsSync(absRoot)) {
            continue;
        }
        const stat = fs.statSync(absRoot);
        if (stat.isFile()) {
            const kind = classifyFile(absRoot, true);
            if (kind && !seen.has(absRoot)) {
                seen.add(absRoot);
                results.push({
                    filePath: absRoot,
                    displayPath: formatDisplayPath(absRoot, absRoot, multiRoot),
                    kind,
                    packageName: path.basename(path.dirname(absRoot)),
                });
            }
            continue;
        }
        const stack = [absRoot];
        while (stack.length > 0) {
            const current = stack.pop();
            // 用户显式传入的根目录本身不应用 ignorePaths，避免传入 examples/risky-skill 时被直接跳过
            if (current !== absRoot && isIgnoredPath(current, config)) {
                continue;
            }
            let entries;
            try {
                entries = fs.readdirSync(current, { withFileTypes: true });
            }
            catch {
                continue;
            }
            for (const entry of entries) {
                const fullPath = path.join(current, entry.name);
                if (isIgnoredPath(fullPath, config)) {
                    continue;
                }
                // 跳过符号链接，防止循环引用或逃逸出目标目录
                if (entry.isSymbolicLink()) {
                    continue;
                }
                if (entry.isDirectory()) {
                    stack.push(fullPath);
                }
                else if (entry.isFile()) {
                    const kind = classifyFile(fullPath, false);
                    if (kind && !seen.has(fullPath)) {
                        seen.add(fullPath);
                        results.push({
                            filePath: fullPath,
                            displayPath: formatDisplayPath(fullPath, absRoot, multiRoot),
                            kind,
                            packageName: inferPackageName(fullPath, absRoot),
                        });
                    }
                }
            }
        }
    }
    return results.sort((a, b) => a.displayPath.localeCompare(b.displayPath));
}
