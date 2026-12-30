# ShipCheck Lite（代码上线前密钥与规范离线体检）

> **100% 本地离线、零第三方依赖的代码上线前安全体检工具与 AI Agent Skill。**

**演示视频（中英日三语字幕）：** [https://youtu.be/tM_bBCJs74Q](https://youtu.be/tM_bBCJs74Q)  
**7 模块完整版（Agensi）：** [ShipCheck Pro 完整版](https://www.agensi.io/skills/shipcheck-pro-offline-security-compliance-audit-kit) · [创作者主页](https://www.agensi.io/creators/maximilian-siegel)


ShipCheck Lite 仅使用 Python 3.8+ 标准库运行，源码全程不上云、无需额外安装依赖、零 API 费用，并会在所有输出中自动对检出密钥进行打码脱敏。

## 核心功能

- **模块 1：密钥与敏感凭证泄露扫描（18 条高精准规则）**
  - 覆盖 OpenAI / Anthropic / Google Gemini API Key、AWS Access/Secret Key、Stripe 生产与测试密钥、GitHub PAT、Slack Token/Webhook、PEM/OpenSSH 私钥、带密码的数据库连接串、Twilio、SendGrid、Discord Webhook、阿里云/腾讯云 AccessKey、硬编码 Bearer 令牌，以及香农熵高随机密钥检测。
  - 自动检查项目中是否存在未加入 `.gitignore` 的 `.env` / `.env.local` / `.env.production` 文件。
- **模块 2：上线前基础规范快检**
  - 检出忘记关闭的调试开关（`DEBUG = True`、`app.run(debug=True)`、写死 `NODE_ENV=development`）。
  - 检出硬编码的万能/管理员密码，以及在控制台日志中打印密码或密钥的危险写法。
  - 检查仓库根目录是否缺失 `.gitignore`。
- **防误报与隐私保护**
  - 自动跳过 `.git/`、`node_modules/`、`venv/`、`.venv/`、`dist/`、`build/`、`__pycache__/`、`.next/`、`vendor/`、二进制文件及超过 2MB 的文件。
  - 内置占位符识别，自动忽略 `YOUR_API_KEY`、`example`、`changeme`、`dummy`、`placeholder`、`xxxx`、`<REDACTED>` 等示例文案。
  - 支持 `.shipcheckignore` 规则文件与代码行内忽略注释（`# shipcheck-ignore`、`// shipcheck-ignore`）。
  - 所有报告中密钥自动打码展示（如 `sk-pro****9xYz`），绝不输出明文密码。

## 快速开始

仅需 **Python 3.8+**，无需安装任何第三方包：

```bash
# 扫描目标项目（中文输出）
python3 scripts/shipcheck.py /path/to/your/project --lang zh

# 英文输出（默认）
python3 scripts/shipcheck.py /path/to/your/project

# 输出 JSON 到终端或文件
python3 scripts/shipcheck.py /path/to/your/project --json
python3 scripts/shipcheck.py /path/to/your/project --json ./audit.json
```

Windows 用户可将 `python3` 替换为 `python`。

## 发布门禁与 CI 退出码

| 门禁结论 | 退出码 | 说明 |
| --- | :---: | --- |
| `PASS` | `0` | 安全分 >= 85，无致命/高危/中危风险 |
| `WARN` | `1` | 存在高危或中危提示，建议修复后上线 |
| `BLOCK` | `2` | 存在致命风险（Critical）或得分低于 50，拦截上线 |

## 开源协议

本项目采用 MIT 协议开源，详见 [LICENSE.txt](LICENSE.txt)。

---

*如果团队或外包交付需要 6 大多语言高危漏洞扫描（SQL 注入/命令注入/XSS/弱加密/关闭 TLS/反序列化与路径穿越）、GPL/AGPL 开源协议合规排雷、Docker/CORS/Cookie 配置审计、一键防呆修复模板，以及可发给甲方签字的离线 HTML 仪表盘 / PR Markdown / SARIF 2.1.0 报告，可进一步了解配套的 [**ShipCheck Pro** 完整版（Agensi）](https://www.agensi.io/skills/shipcheck-pro-offline-security-compliance-audit-kit)（[创作者主页](https://www.agensi.io/creators/maximilian-siegel)）。*
