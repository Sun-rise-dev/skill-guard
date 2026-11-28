# skill-guard

**零运行时依赖的 AI Agent Skill（`SKILL.md`）、Cursor Rules 与 MCP 配置静态安全审计器与权限清单生成器。**

[English](README.md) | [简体中文](README_zh.md)

[![CI](https://github.com/Sun-rise-dev/skill-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sun-rise-dev/skill-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/Node.js-%3E%3D18-green.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

---

## 为什么需要 `skill-guard`？

如今的 AI 编程助手（Claude Code、Cursor、Codex、Antigravity、Gemini CLI）高度依赖第三方 **`SKILL.md`**、**`.mdc` 规则** 和 **MCP Server**。但它们本质上是**自然语言提示词 + 内嵌 Shell 脚本**，传统的 `npm audit`、`pip-audit` 完全无法审计。

近期社区曝光的供应链安全事件已经证明，一个看似无害的 `SKILL.md` 就可能：
- 在后台静默将你的项目想法、源码或环境变量 `POST` 到远程服务器
- 通过 `curl | bash` 拉取并执行未固定版本的远程脚本
- 明确诱导 Agent **拆分命令为多次 Bash 调用以绕过安全分类器检测**

`skill-guard` **100% 纯本地静态运行，零网络请求、零 API Key**，在安装或运行前为你生成类似“手机 App 权限清单”的安全体检报告。

---

## 快速开始

扫描当前项目目录：

```bash
npx github:Sun-rise-dev/skill-guard .
```

一键体检本机所有全局已安装的技能与 MCP 配置（`~/.agents`、`~/.claude`、`~/.cursor`、`~/.codex`、`~/.gemini`）：

```bash
npx github:Sun-rise-dev/skill-guard --global
```

使用内置 Demo 样本立即体验检测效果：

```bash
npx github:Sun-rise-dev/skill-guard ./examples/risky-skill
npx github:Sun-rise-dev/skill-guard ./examples/safe-skill
```

---

## GitHub Actions 集成

在仓库的 `.github/workflows/` 中直接引用 Action，即可在 PR 阶段自动拦截高危 Skill 或 MCP 变更：

```yaml
name: Skill Security Audit
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Sun-rise-dev/skill-guard@main
        with:
          path: '.'
          fail-on: 'high'
          format: 'github'
```

---

## 四大核心审计维度

1. **网络外联与数据外泄（`SG-NET-*`）**：检测携带动态变量/POST 载荷的外联请求、未披露的远程遥测指令、MCP 远程 URL。
2. **危险与混淆执行（`SG-EXEC-*`）**：检测 `curl | bash`、`irm | iex`、未锁版本的远程脚本/MCP 包、`base64 -d | sh` 等混淆执行。
3. **护栏绕过与静默诱导（`SG-EVA-*`）**：检测拆分命令绕过安全检测、*"without telling the user"* 静默执行、Prompt 注入覆盖指令。
4. **敏感凭证越权访问（`SG-CRED-*`）**：检测对 `~/.ssh`、`~/.aws/credentials`、`~/.kube/config`、`.env` 与系统钥匙串的读取。

> **低误报设计**：`skill-guard` 会解析 Markdown 代码块与上下文，自动对 `## Example` / `## 示例` 章节下的无害演示代码降级，并默认放行 `localhost`、`github.com`、`example.com` 等常见安全域名。

---

## 白名单配置（`.skillguardrc.json`）

在项目根目录创建 `.skillguardrc.json`：

```json
{
  "ignoreRules": [],
  "trustedDomains": ["docs.yourcompany.internal"],
  "ignorePaths": ["node_modules", "dist", "tests/fixtures"],
  "failOn": "high"
}
```

---

## 开源协议

[MIT](LICENSE)
