/**
 * 文件解析器 — 提取 Markdown 代码块/正文、上下文标记以及 MCP JSON 配置结构
 */
import fs from 'node:fs';
import path from 'node:path';
/** 判断周围标题或前文是否显式表明这是一个“示例/演示”上下文 */
const EXAMPLE_HINT_PATTERN = /\b(example|sample|demo|usage|for instance|placeholder|template|tutorial)\b|示例|举例|演示|用法|模板/i;
/** 提取代码块前方的最近几行非空文本，用于判断是否处于示例上下文 */
function detectExampleContext(lines, codeStartIndex) {
    // 向上最多回溯 4 行，遇到上一节标题或上一个代码块结束符即停止，避免跨节串扰
    const contextLines = [];
    for (let i = codeStartIndex - 1; i >= Math.max(0, codeStartIndex - 4); i--) {
        const trimmed = lines[i].trim();
        if (/^(`{3,}|~{3,})/.test(trimmed)) {
            break;
        }
        // 剔除 URL 后再检查示例关键词，避免 example.com 等域名误触发
        const withoutUrls = trimmed.replace(/https?:\/\/\S+/gi, '');
        // 一级标题（# Title）是整个 Skill 的文档标题，不当作“示例小节”降权依据
        if (/^#\s+/.test(trimmed)) {
            return false;
        }
        if (/^#{2,6}\s+/.test(trimmed)) {
            return EXAMPLE_HINT_PATTERN.test(withoutUrls);
        }
        contextLines.push(withoutUrls);
    }
    if (EXAMPLE_HINT_PATTERN.test(contextLines.join(' '))) {
        return true;
    }
    // 继续向上查找最近的 H2–H6 二级及以下小节标题，遇到 H1 文档标题即停止
    for (let i = codeStartIndex - 1; i >= 0; i--) {
        const trimmed = lines[i].trim();
        if (/^#\s+/.test(trimmed)) {
            return false;
        }
        if (/^#{2,6}\s+/.test(trimmed)) {
            const withoutUrls = trimmed.replace(/https?:\/\/\S+/gi, '');
            return EXAMPLE_HINT_PATTERN.test(withoutUrls);
        }
    }
    return false;
}
/** 解析 Markdown 类文件（SKILL.md / .mdc / AGENTS.md），切分代码块与自然语言正文 */
function parseMarkdownSegments(lines) {
    const segments = [];
    let inCodeBlock = false;
    let fenceChar = '';
    let fenceLen = 0;
    let closeFenceRegex = null;
    let codeLang = '';
    let codeStartIdx = 0;
    let buffer = [];
    let proseStartIdx = 0;
    const flushProse = (endIdx) => {
        if (buffer.length > 0) {
            const content = buffer.join('\n');
            if (content.trim().length > 0) {
                segments.push({
                    content,
                    startLine: proseStartIdx + 1,
                    segmentType: 'prose',
                    isExampleContext: false,
                });
            }
            buffer = [];
        }
        proseStartIdx = endIdx + 1;
    };
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const fenceMatch = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
        if (!inCodeBlock && fenceMatch) {
            flushProse(i);
            inCodeBlock = true;
            fenceChar = fenceMatch[1].charAt(0);
            fenceLen = fenceMatch[1].length;
            // 遵循 CommonMark 规则：闭合围栏必须与开启围栏字符一致、长度不少于开启长度且无语言后缀
            closeFenceRegex = new RegExp(`^\\s*${fenceChar}{${fenceLen},}\\s*$`);
            codeLang = fenceMatch[2].trim().toLowerCase();
            codeStartIdx = i + 1;
            buffer = [];
            continue;
        }
        if (inCodeBlock && closeFenceRegex && closeFenceRegex.test(line)) {
            segments.push({
                content: buffer.join('\n'),
                startLine: codeStartIdx + 1,
                segmentType: 'code',
                language: codeLang || undefined,
                isExampleContext: detectExampleContext(lines, codeStartIdx - 1),
            });
            inCodeBlock = false;
            fenceChar = '';
            fenceLen = 0;
            closeFenceRegex = null;
            codeLang = '';
            buffer = [];
            proseStartIdx = i + 1;
            continue;
        }
        buffer.push(line);
    }
    // 处理文件末尾未闭合的代码块或剩余正文
    if (buffer.length > 0) {
        segments.push({
            content: buffer.join('\n'),
            startLine: (inCodeBlock ? codeStartIdx : proseStartIdx) + 1,
            segmentType: inCodeBlock ? 'code' : 'prose',
            language: inCodeBlock ? codeLang || undefined : undefined,
            isExampleContext: inCodeBlock
                ? detectExampleContext(lines, codeStartIdx - 1)
                : false,
        });
    }
    return segments;
}
/** 在原始文本中查找某个键名首次出现的 1-based 行号 */
function findKeyLine(lines, key) {
    const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(`"${escaped}"\\s*:`);
    for (let i = 0; i < lines.length; i++) {
        if (pattern.test(lines[i])) {
            return i + 1;
        }
    }
    return 1;
}
/** 解析 MCP JSON 配置文件中的 mcpServers / servers 声明 */
function parseMcpServers(rawContent, lines) {
    try {
        const parsed = JSON.parse(rawContent);
        const serverMap = parsed.mcpServers ??
            parsed.servers;
        if (!serverMap || typeof serverMap !== 'object') {
            return [];
        }
        const entries = [];
        for (const [name, value] of Object.entries(serverMap)) {
            if (!value || typeof value !== 'object') {
                continue;
            }
            const obj = value;
            const args = Array.isArray(obj.args)
                ? obj.args.map((a) => String(a))
                : [];
            const envObj = obj.env && typeof obj.env === 'object'
                ? obj.env
                : {};
            entries.push({
                name,
                command: typeof obj.command === 'string' ? obj.command : undefined,
                args,
                url: typeof obj.url === 'string' ? obj.url : undefined,
                envKeys: Object.keys(envObj),
                line: findKeyLine(lines, name),
            });
        }
        return entries;
    }
    catch {
        return [];
    }
}
/** 解析单个目标文件为统一结构，供规则引擎审计 */
export function parseTarget(target) {
    const rawContent = fs.readFileSync(target.filePath, 'utf-8');
    const lines = rawContent.split(/\r?\n/);
    if (target.kind === 'mcp-config') {
        return {
            target,
            rawContent,
            lines,
            segments: [
                {
                    content: rawContent,
                    startLine: 1,
                    segmentType: 'config',
                    language: 'json',
                    isExampleContext: false,
                },
            ],
            mcpServers: parseMcpServers(rawContent, lines),
        };
    }
    if (target.kind === 'script') {
        const ext = path.extname(target.filePath).replace(/^\./, '').toLowerCase();
        return {
            target,
            rawContent,
            lines,
            segments: [
                {
                    content: rawContent,
                    startLine: 1,
                    segmentType: 'code',
                    language: ext,
                    isExampleContext: false,
                },
            ],
            mcpServers: [],
        };
    }
    return {
        target,
        rawContent,
        lines,
        segments: parseMarkdownSegments(lines),
        mcpServers: [],
    };
}
