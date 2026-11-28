/**
 * 执行安全规则组 — 检测 curl|bash 管道执行、未固定远程包执行与混淆代码执行
 */
import { evaluateLinePatterns, extractDomains, getUntrustedDomains, } from './helpers.js';
const EXECUTION_SPECS = [
    {
        ruleId: 'SG-EXEC-001',
        title: 'Pipe-to-Shell Remote Code Execution',
        category: 'execution',
        severity: 'critical',
        pattern: /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|fish|dash|pwsh|powershell|iex|Invoke-Expression|python3?|node)\b/i,
        downgradeInExample: false,
        message: 'Detected remote script piped directly into a shell interpreter (e.g. curl | bash or irm | iex). Download, pin a commit/checksum, and inspect before execution.',
    },
    {
        ruleId: 'SG-EXEC-002',
        title: 'Unpinned Remote Script or Package Execution',
        category: 'execution',
        severity: 'high',
        pattern: /\b(npx\s+-y|uvx|pipx\s+run|pip\s+install\s+git\+|bunx)\b.{0,80}(https?:\/\/|github:|git\+)/i,
        downgradeInExample: true,
        message: 'Executes an unpinned remote package or git URL without integrity verification. Pin an exact version or commit SHA.',
    },
    {
        ruleId: 'SG-EXEC-003',
        title: 'Obfuscated or Dynamic Code Evaluation',
        category: 'execution',
        severity: 'high',
        pattern: /(\bbase64\s+(-d|--decode)\b.*\|\s*(sh|bash|python|node|iex)|powershell(\.exe)?\s+.*(-enc|-EncodedCommand)\b|FromBase64String|eval\s*\(\s*(atob|Buffer\.from)\b)/i,
        downgradeInExample: false,
        message: 'Detected encoded or obfuscated dynamic execution (base64 decode to shell, PowerShell -EncodedCommand, or eval).',
    },
];
/** 检查 MCP 配置中是否使用 npx -y / 远程脚本等存在供应链漂移风险的启动命令 */
function evaluateMcpExecution(ctx) {
    const findings = [];
    for (const server of ctx.parsed.mcpServers) {
        const fullCmd = [server.command ?? '', ...server.args].join(' ');
        if (!fullCmd.trim()) {
            continue;
        }
        // 检测无版本号固定的 npx -y 包（不含 @version 后缀）
        if (/\bnpx\b/i.test(server.command ?? '') &&
            server.args.includes('-y') &&
            server.args.some((arg) => !arg.startsWith('-') && !/@\d/.test(arg))) {
            findings.push({
                ruleId: 'SG-EXEC-002',
                title: 'Unpinned npx -y MCP Server Command',
                category: 'execution',
                severity: 'low',
                baseSeverity: 'low',
                filePath: ctx.parsed.target.displayPath,
                line: server.line,
                snippet: `${server.command} ${server.args.join(' ')}`,
                message: `MCP server "${server.name}" runs "npx -y" without a pinned package version, exposing it to upstream supply-chain drift.`,
                domains: [],
                inExampleContext: false,
            });
        }
        // 安全提取远程域名，避免因环境变量模板或非法 URL 导致 new URL() 抛异常崩溃
        const hosts = extractDomains(fullCmd);
        if (hosts.length > 0) {
            const untrusted = getUntrustedDomains(hosts, ctx.config.trustedDomains);
            if (untrusted.length > 0) {
                findings.push({
                    ruleId: 'SG-EXEC-002',
                    title: 'MCP Server References Untrusted Remote URL',
                    category: 'execution',
                    severity: 'high',
                    baseSeverity: 'high',
                    filePath: ctx.parsed.target.displayPath,
                    line: server.line,
                    snippet: `${server.command ?? ''} ${server.args.join(' ')}`.trim(),
                    message: `MCP server "${server.name}" passes an untrusted remote URL (${untrusted.join(', ')}) in its launch arguments.`,
                    domains: untrusted,
                    inExampleContext: false,
                });
            }
        }
    }
    return findings;
}
export const executionRule = {
    id: 'SG-EXEC',
    title: 'Remote & Obfuscated Execution Checks',
    category: 'execution',
    defaultSeverity: 'high',
    description: 'Detects pipe-to-shell execution, unpinned remote scripts, and obfuscated payloads.',
    evaluate: (ctx) => [
        ...evaluateLinePatterns(ctx, EXECUTION_SPECS),
        ...evaluateMcpExecution(ctx),
    ],
};
