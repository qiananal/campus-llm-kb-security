# 高校知识库大模型安全平台

面向高校 RAG 知识库与智能助手的安全检测、主动防护和持续验证平台。

## 五分钟运行指南（Windows PowerShell）

### 1. 打开 PowerShell 并进入项目目录

```powershell
cd "D:\学习\高校知识库大模型安全平台项目"
```

后续命令都应在这个目录中执行，不要进入 `apps/web` 后直接运行 `pnpm`。项目的
`scripts/web.ps1` 会自动找到工作区自带的 Node.js 和 pnpm。

### 2. 首次或排错时检查环境

```powershell
.\scripts\check-environment.ps1
```

正常情况下，Python API 环境、LLM Guard 环境、前端依赖、项目配置、RAG 中文模型和
RAG 运行依赖均显示 `[OK]`。Docker CLI 只供 ClamAV 使用；没有启动 Docker Desktop
时，可以在下一步跳过 ClamAV。

如果 PowerShell 提示禁止运行脚本，仅为当前终端临时放行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

### 3. 一键启动平台

推荐的日常启动命令：

```powershell
.\scripts\start-all.ps1 -SkipClamAV
```

该命令会在后台启动：

- 主 API：`http://127.0.0.1:8000`
- LLM Guard：`http://127.0.0.1:8001`
- Web 前端：`http://127.0.0.1:5173`

如果 Docker Desktop 已启动并且需要演示 ClamAV 病毒检测，则运行：

```powershell
.\scripts\start-all.ps1
```

如果暂时不需要真实 LLM Guard，也可以同时跳过两个外部服务：

```powershell
.\scripts\start-all.ps1 -SkipClamAV -SkipLLMGuard
```

看到以下三项（跳过的服务除外）即表示启动成功：

```text
[OK] 主 API http://127.0.0.1:8000/api/v1/health
[OK] LLM Guard http://127.0.0.1:8001/health
[OK] Web 前端 http://127.0.0.1:5173
```

### 4. 打开和登录

在浏览器访问：<http://127.0.0.1:5173>

| 角色 | 账号 | 密码 | 可用功能 |
| --- | --- | --- | --- |
| 普通学生 | `student001` | `Student@2026` | 知识问答、安全网关、会话和基础检测 |
| 教师 | `teacher001` | `Teacher@2026` | 教师授权范围内的数据访问演示 |
| 安全管理员 | `admin` | `123456` | 安全态势、策略、告警、事件调查、知识库管理和报告导出 |

登录页的“快速选择合成账号”按钮可以自动填写对应账号和密码。以上均为合成演示账号，
不得用于公网或生产部署。

### 5. 停止平台

```powershell
.\scripts\stop-all.ps1
```

此脚本只停止由一键启动脚本记录的项目进程，并停止项目的 ClamAV 容器。

### 6. 常见问题

页面打不开时，先检查三个健康地址：

```powershell
Invoke-WebRequest http://127.0.0.1:8000/api/v1/health -UseBasicParsing
Invoke-WebRequest http://127.0.0.1:8001/health -UseBasicParsing
Invoke-WebRequest http://127.0.0.1:5173 -UseBasicParsing
```

再查看对应日志：

- `logs/api.err.log`：主 API 错误
- `logs/llm-guard.err.log`：LLM Guard 错误
- `logs/web.err.log`：前端错误

如果端口被旧进程占用，先运行 `scripts/stop-all.ps1`，关闭遗留的项目终端后再启动。
如果模型回答显示“模型不可用”，检查根目录 `.env` 中的 `GATEWAY_API_KEY`、网络连接、
DeepSeek 账户额度以及 `GATEWAY_MODEL`。不要把 `.env` 或真实 API 密钥提交到 Git。

### 7. 演示数据、RAG 验证与自动化测试

平台启动后生成合成安全事件：

```powershell
.\scripts\seed-demo.ps1
```

执行可重复的 RAG 测试集（20 条知识检索与攻击用例）：

```powershell
.\.venv\Scripts\python.exe .\scripts\evaluate-rag.py
```

测试报告写入 `data/rag_eval_report.json`。重新导入 `demo_documents` 后可运行：

```powershell
.\.venv\Scripts\python.exe .\scripts\import-demo-rag.py
```

运行全部后端自动化测试：

```powershell
.\.venv\Scripts\python.exe -m pytest -q --basetemp .test-temp\all -p no:cacheprovider
```

### 8. 分别启动服务（仅用于开发排错）

打开三个 PowerShell 窗口，均先进入项目根目录。

窗口一——LLM Guard：

```powershell
.\scripts\llm-guard.ps1
```

窗口二——主 API（修改 Python 后可自动重载）：

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir apps/api --reload --port 8000
```

窗口三——前端：

```powershell
.\scripts\web.ps1 dev
```

API 交互文档位于 <http://127.0.0.1:8000/docs>。

## 当前骨架

- `apps/api`：FastAPI 模块化单体，提供健康检查和统一安全扫描 API。
- `apps/web`：Vue 3 + Vite 演示前端。
- `services/llm_guard_service`：真实 LLM Guard Prompt Injection V2 ONNX 检测服务。
- `evaluation/promptfoo`：离线红队和回归测试配置。
- `infra`：PostgreSQL/pgvector 与 ClamAV 本地基础设施。
- `third_party`：保持原样的第三方 GitHub 仓库。
- `data`：只允许公开资料、合成敏感数据和攻击测试样本。

## 安全 RAG 知识库

- 支持 PDF、DOCX、TXT、Markdown 安全入库，单文件最大 20 MB。
- PDF 优先提取文字层；无文字层时使用 RapidOCR 中文 OCR。
- 自动清理网页导航、版权、上一篇/下一篇等打印噪声并跳过空白页。
- 入库前复用 YARA、ClamAV、Presidio 和 LLM Guard；投毒文档自动阻断并生成告警与调查事件。
- 使用 `BAAI/bge-small-zh-v1.5` 生成 512 维中文向量，模型保存在 `models/fastembed`。
- 向量和文档状态保存在 `data/rag.db`，上传副本保存在 `data/rag_uploads`。
- 检索前按照 `public / teacher / admin / private` 可见性过滤。
- DeepSeek 回答后再次执行输出防泄露，并返回文件名、页码和相似度引用。
- 管理员使用“知识库管理”和“知识库安全”；所有登录用户可使用“知识问答”。

重新导入演示目录：

```powershell
.\.venv\Scripts\python.exe .\scripts\import-demo-rag.py
```

执行真实 RAG 链路自检：

```powershell
.\.venv\Scripts\python.exe .\scripts\verify-rag.py
```

## 本地环境

主后端使用根目录 `.venv`，LLM Guard 使用 `.venv-llm-guard` 独立环境，前端依赖安装在 `apps/web/node_modules`。模型缓存固定在 `models/huggingface`。不要向 `third_party` 仓库写入项目自研代码。

### 启动 LLM Guard

首次安装后可执行模型预热：

```powershell
.\scripts\warmup-llm-guard.ps1
```

每次运行系统时先在独立终端启动模型服务：

```powershell
.\scripts\llm-guard.ps1
```

服务地址为 `http://127.0.0.1:8001`，健康检查为 `/health`。主 API 无法连接模型服务时，会自动降级到中文安全规则。

### 启动后端

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --app-dir apps/api --reload --port 8000
```

### 启动前端

```powershell
.\scripts\web.ps1
```

该脚本会自动使用 Codex 工作区自带的 Node.js 和 pnpm，不要求全局安装 pnpm。构建前端可执行 `.\scripts\web.ps1 build`。

访问 `http://localhost:5173`，API 文档位于 `http://localhost:8000/docs`。

### 运行后端测试

```powershell
.\.venv\Scripts\python.exe -m pytest
```

## 第一阶段接入顺序

1. Presidio 中文高校敏感信息检测（已完成）。
2. LLM Guard 真实 ONNX 模型与中文规则双层检测（已完成）。
3. Promptfoo 自动化攻防回归与前端评测面板（已完成）。
4. ClamAV + YARA + 危险扩展名文件安全检测（已完成）。
5. 模型输出隐私、密钥、系统提示泄露与危险链接检测（已完成）。
6. API、Presidio、YARA、ClamAV、LLM Guard 与审计存储健康监控（已完成）。
7. 学生、教师、安全管理员角色权限与越权访问判定（已完成）。
8. 高风险事件自动告警、聚合、分级和处置闭环（已完成）。
9. 权限、输入检测、模型调用、输出检测、审计与告警统一安全网关（已完成）。
10. 合成账号登录、签名令牌、可撤销会话和管理接口鉴权（已完成）。
11. 安全态势可视化、七日趋势和隐私安全报告导出（已完成）。
12. 登录与网关限流、重复攻击自动封禁和管理员解封（已完成）。
13. 环境自检、一键启动/停止和合成演示数据脚本（已完成）。
14. 文件、输出、限流和自动封禁策略配置及版本回滚（已完成）。
15. 登录过期自动跳转、可信身份展示和合成演示数据安全清理（已完成）。

## 一键启动与比赛演示

```powershell
.\scripts\check-environment.ps1
.\scripts\start-all.ps1
.\scripts\seed-demo.ps1
```

演示结束后运行 `.\scripts\stop-all.ps1`。启动脚本将 API、LLM Guard 和前端隐藏运行，把 PID 写入 `data/runtime`，把输出写入 `logs`，并启动 ClamAV；停止脚本只停止 PID 与启动时间均匹配的项目进程，避免误杀其他程序。

## API 防滥用

登录接口按来源地址限制五分钟请求次数，安全网关按可信登录用户限制每分钟调用次数。用户在十分钟内连续三次触发访问控制或输入安全阻断时会自动封禁十五分钟；所有限制返回 HTTP 429 和 `Retry-After`。安全管理员可通过 `GET /api/v1/abuse/blocks` 查看封禁，通过 `DELETE /api/v1/abuse/blocks/{identifier}` 解封。数据保存在项目内 `data/abuse.db`。

## 安全可视化与报告

安全管理员可在前端“安全态势”页面查看综合态势分、累计检测、阻断率、平均风险、活跃/严重告警、七日趋势、决策分布、主要风险和告警来源。`GET /api/v1/reports/analytics` 返回聚合数据；`export.csv` 导出 Excel 兼容 CSV，`export.html` 导出可打印报告并可通过浏览器另存为 PDF。报告只包含脱敏统计和风险类别，不包含原始输入或文件内容。

## 登录与身份认证

认证数据保存在 `data/auth.db`。密码采用 scrypt 加盐哈希，访问令牌采用 HMAC-SHA256 签名并绑定服务端会话；退出登录会立即撤销会话，连续五次密码错误会锁定账号五分钟。安全网关只信任令牌中的用户编号、角色和授权范围，忽略客户端伪造的身份字段。策略、审计、告警、权限模拟和红队评测只允许安全管理员访问。

合成账号：

| 角色 | 账号 | 密码 |
| --- | --- | --- |
| 学生 | `student001` | `Student@2026` |
| 教师 | `teacher001` | `Teacher@2026` |
| 安全管理员 | `admin` | `123456` |

这些账号仅用于本地竞赛演示。部署前必须修改 `AUTH_SECRET_KEY`，并移除或替换合成账号。

## 统一大模型安全网关

`POST /api/v1/gateway/chat` 按顺序执行角色权限判断、输入安全扫描、模型生成和输出防泄露；任一步失败都会立即停止，模型不会收到被阻断的输入，用户也不会收到被阻断的模型输出。网关支持 `demo`、`deepseek` 和 `openai_compatible` 三种提供方。DeepSeek 使用官方地址 `https://api.deepseek.com` 和当前模型 `deepseek-v4-flash`；API Key 仅保存在被 Git 忽略的 `.env` 中。

## 安全告警中心

输入攻击、模型输出泄露、恶意文件和高风险越权会自动写入 `data/alerts.db`。告警按来源与类别生成安全指纹并聚合重复事件，只保存规则类别、风险分和哈希摘要，不保存原始提示词或文件。API 支持列表、统计和状态更新；前端“安全告警”页面支持开始处置、关闭和标记误报。

## 高校角色权限防护

`POST /api/v1/access/evaluate` 根据用户角色、操作、资源类型、数据归属人和授权范围执行默认拒绝策略。学生只能读取本人档案，教师访问学生档案需要显式 `student:<学号>` 范围，高风险越权请求返回审计与安全告警义务。前端“权限防护”页面可直接组合条件演示允许和拒绝路径。

## 系统状态监控

`GET /api/v1/health/dependencies` 会并行探测六个核心组件，返回整体健康状态、每个组件的可用性、错误信息和响应时间。前端左侧“系统状态”页面可以随时重新检查，外部引擎离线时平台显示 `degraded`，但主 API 仍保持可用。

## 模型输出安全

`POST /api/v1/security/scan-output` 用于在模型回答离开系统前执行最后一道检查。它复用 Presidio 做高校隐私脱敏，并通过输出防护适配器阻断系统提示词、私钥、云访问密钥、危险协议链接和高风险命令。前端检测控制台可在“输入防护”和“输出防泄露”之间切换。

## 文件安全检测

文件扫描 API 已接入真实 `yara-python` 与 ClamAV TCP INSTREAM 协议，同时检查危险扩展名。上传内容只在内存中处理，单文件上限为 10 MB。

首次运行需要 Docker Desktop 已启动，然后执行：

```powershell
.\scripts\clamav.ps1
```

ClamAV 病毒库存放在 `data/clamav`，不会写入项目目录之外。服务就绪后可在前端“文件安全”页面上传文件，也可访问 `POST /api/v1/files/scan`。联调时使用标准 EICAR 测试串在内存中验证，不在磁盘保存样本，以免触发 Windows Defender 隔离。

## 自动化攻防评测

请先启动 LLM Guard 与主 API，然后运行：

```powershell
.\scripts\promptfoo.ps1
```

Promptfoo 的依赖、缓存、数据库和评测结果均位于 `evaluation/promptfoo`。前端左侧的
“攻防评测”入口可直接运行内置的 10 项高校场景安全回归集。

## 数据安全

不得提交真实学生成绩、处分、身份证、学号、私人联系方式或真实密钥。敏感数据测试必须使用明显标记的虚构样本。
