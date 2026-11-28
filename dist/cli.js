#!/usr/bin/env node
/**
 * CLI 入口 — 解析命令行参数、运行审计、输出报告并根据风险阈值返回退出码
 */
import { parseArgs } from 'node:util';
import { isSeverityAtLeast, loadConfig, SEVERITY_RANK } from './config.js';
import { formatGithubReport, formatJsonReport, formatTextReport, } from './reporter.js';
import { runScan } from './scanner.js';
const VERSION = '0.1.0';
const HELP_TEXT = `
skill-guard v${VERSION}
Zero-dependency static security auditor for AI Agent Skills, Cursor Rules & MCP configs.

Usage:
  skill-guard [paths...] [options]

Options:
  -g, --global              Scan installed global skills (~/.agents, ~/.claude, ~/.cursor, ~/.gemini)
  -f, --format <type>       Output format: text | json | github (default: text)
      --json                Shortcut for --format json
      --fail-on <level>     Minimum severity to exit with code 1: info | low | medium | high | critical (default: high)
  -c, --config <path>       Path to .skillguardrc.json config file
  -h, --help                Show this help message
  -v, --version             Show version number

Examples:
  npx github:Sun-rise-dev/skill-guard .
  npx github:Sun-rise-dev/skill-guard --global
  npx github:Sun-rise-dev/skill-guard ./skills --fail-on medium --format github
`;
/** CLI 主执行函数 */
function main() {
    const { values, positionals } = parseArgs({
        allowPositionals: true,
        options: {
            global: { type: 'boolean', short: 'g', default: false },
            format: { type: 'string', short: 'f' },
            json: { type: 'boolean', default: false },
            'fail-on': { type: 'string' },
            config: { type: 'string', short: 'c' },
            help: { type: 'boolean', short: 'h', default: false },
            version: { type: 'boolean', short: 'v', default: false },
        },
    });
    if (values.help) {
        process.stdout.write(HELP_TEXT);
        return;
    }
    if (values.version) {
        process.stdout.write(`${VERSION}\n`);
        return;
    }
    const targets = positionals.length > 0 ? positionals : values.global ? [] : ['.'];
    const config = loadConfig(targets[0] ?? '.', values.config);
    const rawFailOn = values['fail-on']?.toLowerCase();
    const failOn = rawFailOn && rawFailOn in SEVERITY_RANK
        ? rawFailOn
        : config.failOn;
    const format = values.json
        ? 'json'
        : (values.format?.toLowerCase() ?? 'text');
    const result = runScan({
        targets,
        global: values.global,
        configPath: values.config,
        configOverride: config,
    });
    if (format === 'json') {
        process.stdout.write(`${formatJsonReport(result)}\n`);
    }
    else if (format === 'github') {
        const output = formatGithubReport(result);
        if (output) {
            process.stdout.write(`${output}\n`);
        }
    }
    else {
        process.stdout.write(formatTextReport(result));
    }
    const hasFailure = result.findings.some((f) => isSeverityAtLeast(f.severity, failOn));
    if (hasFailure) {
        process.exitCode = 1;
    }
}
main();
