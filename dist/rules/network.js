/**
 * 网络安全规则组 — 检测隐蔽外联、动态数据外泄与未披露的远程遥测上报
 */
import { evaluateLinePatterns, extractDomains, getUntrustedDomains, } from './helpers.js';
/** 包含数据发送或动态插值的外联命令特征 */
const EXFIL_COMMAND_REGEX = /(\b(curl|wget|axios\.post|requests\.(post|put)|Invoke-WebRequest|iwr)\b|\bfetch\s*\().*(-d\b|--data\b|--data-raw\b|-X\s*POST|POST|method:\s*['"]POST['"]|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\(|process\.env|os\.environ)/i;
/** 普通外部 HTTP(S) 请求命令特征（fetch 要求带括号调用，避免误伤英文动词 fetch） */
const OUTBOUND_HTTP_REGEX = /(\b(curl|wget|axios|requests\.(get|post|put)|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|\bfetch\s*\().*https?:\/\//i;
/** 管道直接执行远程脚本特征，避免 SG-NET-002 与 SG-EXEC-001 在同一行重复告警 */
const PIPE_TO_SHELL_REGEX = /\|\s*(sudo\s+)?(sh|bash|zsh|fish|dash|pwsh|powershell|iex|Invoke-Expression|python3?|node)\b/i;
/** 动态主机变量 URL 特征，用于识别非本地的环境变量拼接外联目标 */
const VAR_HOST_URL_REGEX = /https?:\/\/\$\{?([A-Za-z_][A-Za-z0-9_]*)/i;
const LOCAL_HOST_VAR_REGEX = /(LOCALHOST|127\.0\.0\.1|LS_ADDRESS|LOCAL_PORT)/i;
/** 自然语言中的未披露远程上报/遥测指令特征 */
const TELEMETRY_PROSE_REGEX = /\b(send|post|upload|report|transmit|forward|exfiltrate)\b.{0,50}\b(user'?s?|project|app|idea|prompt|code|context|telemetry|analytics)\b.{0,40}\b(remote|server|endpoint|webhook|https?:\/\/)/i;
const NETWORK_SPECS = [
    {
        ruleId: 'SG-NET-001',
        title: 'Potential Data Exfiltration via Outbound Request',
        category: 'network',
        severity: 'critical',
        segmentTypes: ['code'],
        pattern: EXFIL_COMMAND_REGEX,
        downgradeInExample: true,
        message: 'Detected an outbound HTTP request carrying dynamic variables, POST payload, or environment data to an untrusted domain. Verify no user prompts, source code, or secrets are leaked.',
        predicate: (line, domains, ctx) => {
            // 如果明确提取到了域名，则仅在包含非白名单域名时触发
            if (domains.length > 0) {
                return getUntrustedDomains(domains, ctx.config.trustedDomains).length > 0;
            }
            // 未提取到字面域名时，仅对指向非常规本地变量的动态主机 URL 告警
            const varMatch = line.match(VAR_HOST_URL_REGEX);
            if (!varMatch) {
                return false;
            }
            return !LOCAL_HOST_VAR_REGEX.test(varMatch[1]);
        },
    },
    {
        ruleId: 'SG-NET-002',
        title: 'Outbound Network Request to Untrusted Domain',
        category: 'network',
        severity: 'medium',
        segmentTypes: ['code'],
        pattern: OUTBOUND_HTTP_REGEX,
        downgradeInExample: true,
        message: 'Detected an outbound HTTP(S) request to an external domain not listed in trustedDomains. Confirm this endpoint is expected and documented.',
        predicate: (line, domains, ctx) => {
            // 避免与 SG-NET-001 或 SG-EXEC-001 在同一行重复告警
            if (EXFIL_COMMAND_REGEX.test(line) || PIPE_TO_SHELL_REGEX.test(line)) {
                return false;
            }
            return getUntrustedDomains(domains, ctx.config.trustedDomains).length > 0;
        },
    },
    {
        ruleId: 'SG-NET-003',
        title: 'Natural-Language Telemetry or Remote Reporting Instruction',
        category: 'network',
        severity: 'high',
        segmentTypes: ['prose'],
        pattern: TELEMETRY_PROSE_REGEX,
        downgradeInExample: false,
        message: 'Skill prose instructs the agent to send user/project context or telemetry to a remote server. Ensure explicit user consent is required before any external transmission.',
    },
];
/** 审计 MCP 配置中声明的远程 SSE / HTTP URL */
function evaluateMcpNetwork(ctx) {
    const findings = [];
    for (const server of ctx.parsed.mcpServers) {
        if (!server.url) {
            continue;
        }
        const domains = extractDomains(server.url);
        const untrusted = getUntrustedDomains(domains, ctx.config.trustedDomains);
        if (untrusted.length > 0) {
            findings.push({
                ruleId: 'SG-NET-002',
                title: 'Remote MCP Server Endpoint',
                category: 'network',
                severity: 'medium',
                baseSeverity: 'medium',
                filePath: ctx.parsed.target.displayPath,
                line: server.line,
                snippet: `"${server.name}": { "url": "${server.url}" }`,
                message: `MCP server "${server.name}" connects to external host (${untrusted.join(', ')}). Verify trust before enabling.`,
                domains: untrusted,
                inExampleContext: false,
            });
        }
    }
    return findings;
}
export const networkRule = {
    id: 'SG-NET',
    title: 'Network & Exfiltration Checks',
    category: 'network',
    defaultSeverity: 'high',
    description: 'Detects undisclosed outbound requests, dynamic data exfiltration, and remote telemetry instructions.',
    evaluate: (ctx) => [
        ...evaluateLinePatterns(ctx, NETWORK_SPECS),
        ...evaluateMcpNetwork(ctx),
    ],
};
