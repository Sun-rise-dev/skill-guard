/**
 * 核心类型定义 — 描述扫描目标、风险发现项、权限清单、规则与配置结构
 */
/** 风险严重程度，按从低到高排序 */
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
/** 风险所属四大安全维度 */
export type RuleCategory = 'network' | 'execution' | 'evasion' | 'credentials';
/** 被扫描文件的类型分类 */
export type TargetFileKind = 'skill-markdown' | 'agent-rules' | 'mcp-config' | 'script';
/** 发现到的待审计目标文件 */
export interface DiscoveredTarget {
    /** 文件绝对路径 */
    filePath: string;
    /** 相对于扫描根目录的展示路径 */
    displayPath: string;
    /** 文件分类 */
    kind: TargetFileKind;
    /** 所属技能包或目录名称 */
    packageName: string;
}
/** 从 Markdown 或脚本中提取出的代码/文本片段 */
export interface ParsedSegment {
    /** 片段内容 */
    content: string;
    /** 片段在原文件中的起始行号（从 1 开始） */
    startLine: number;
    /** 片段类型：代码块、自然语言正文、或配置文件 */
    segmentType: 'code' | 'prose' | 'config';
    /** 代码块语言标识（如 bash、python、json） */
    language?: string;
    /** 周围上下文是否包含示例/说明性提示（用于降低纯文档示例的误报） */
    isExampleContext: boolean;
}
/** 解析后的目标文件结构 */
export interface ParsedTarget {
    target: DiscoveredTarget;
    /** 原始文本内容 */
    rawContent: string;
    /** 按行切分的原始内容 */
    lines: string[];
    /** 提取出的结构化片段列表 */
    segments: ParsedSegment[];
    /** 若为 MCP 配置文件，解析出的服务器列表 */
    mcpServers: McpServerEntry[];
}
/** MCP 配置中的单个服务器声明 */
export interface McpServerEntry {
    name: string;
    command?: string;
    args: string[];
    url?: string;
    envKeys: string[];
    /** 声明所在的大致行号 */
    line: number;
}
/** 单条安全审计发现 */
export interface Finding {
    /** 规则唯一标识，例如 SG-NET-001 */
    ruleId: string;
    /** 规则标题 */
    title: string;
    /** 所属安全分类 */
    category: RuleCategory;
    /** 严重程度（已结合上下文降权或升权） */
    severity: Severity;
    /** 原始未降权前的严重程度 */
    baseSeverity: Severity;
    /** 命中文件展示路径 */
    filePath: string;
    /** 命中行号（从 1 开始） */
    line: number;
    /** 命中的代码或文本摘要 */
    snippet: string;
    /** 风险解释与修复建议 */
    message: string;
    /** 命中的外部域名（若有） */
    domains: string[];
    /** 是否命中在示例上下文中 */
    inExampleContext: boolean;
}
/** 单个能力权限摘要（类似手机 App 权限清单） */
export interface PermissionManifest {
    /** 检测到的外联域名列表 */
    networkDomains: string[];
    /** 检测到的敏感文件路径或环境变量访问 */
    sensitivePaths: string[];
    /** 是否包含 Shell 命令执行或远程脚本执行能力 */
    shellCommands: string[];
    /** 声明使用的 MCP 工具/外部服务 */
    mcpServers: string[];
}
/** 白名单与审计配置（对应 .skillguardrc.json） */
export interface SkillGuardConfig {
    /** 忽略的规则 ID 列表，如 ["SG-NET-002"] */
    ignoreRules: string[];
    /** 受信任的域名白名单，命中的域名将降级或忽略外联告警 */
    trustedDomains: string[];
    /** 忽略的文件 glob 或路径子串 */
    ignorePaths: string[];
    /** 触发非零退出码的最低风险等级 */
    failOn: Severity;
}
/** 规则匹配上下文 */
export interface RuleContext {
    parsed: ParsedTarget;
    config: SkillGuardConfig;
}
/** 安全规则接口 */
export interface AuditRule {
    id: string;
    title: string;
    category: RuleCategory;
    defaultSeverity: Severity;
    description: string;
    evaluate: (ctx: RuleContext) => Finding[];
}
/** 单次完整扫描结果 */
export interface ScanResult {
    /** 扫描根目录列表 */
    scannedRoots: string[];
    /** 扫描的文件总数 */
    totalFiles: number;
    /** 聚合后的权限清单 */
    permissions: PermissionManifest;
    /** 所有未被过滤的风险发现 */
    findings: Finding[];
    /** 被白名单过滤掉的数量 */
    suppressedCount: number;
    /** 整体风险评分（0-100，越高越危险） */
    riskScore: number;
    /** 各严重级别计数 */
    counts: Record<Severity, number>;
    /** 扫描耗时（毫秒） */
    durationMs: number;
}
