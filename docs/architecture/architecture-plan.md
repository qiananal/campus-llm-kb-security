# Architecture Plan: 高校知识库大模型安全平台

## Executive Summary

MVP 采用模块化单体：Vue 前端访问 FastAPI；FastAPI 内部划分知识治理、安全编排、身份权限和审计模块；PostgreSQL/pgvector 保存业务元数据和向量；第三方安全项目通过适配器接入。Promptfoo 独立执行离线红队测试，不进入实时请求链路。

## Assumptions And Non-Goals

- 当前面向竞赛原型和 3-4 人团队，优先可演示、可测试和低运维成本。
- 只使用公开资料、合成敏感数据和隔离攻击样本。
- 不训练基础大模型，不接入真实校内登录系统，不做未授权渗透。

## Architecture Drivers

1. 数据安全和权限前置。
2. 八周内形成稳定纵向切片。
3. 第三方组件可替换、可升级。
4. 防护效果可量化复现。

## Recommended Architecture

- Frontend: Vue 3 + Vite。
- Backend: Python 3.12 + FastAPI 模块化单体。
- Storage: PostgreSQL + pgvector；文件使用本地对象目录，后续可换 MinIO。
- Security: 自研编排器统一接入 LLM Guard、Presidio、ClamAV 和 YARA。
- Evaluation: Promptfoo 通过 HTTP 调用平台测试接口。

## First Vertical Slice

`POST /api/v1/security/scan` 接收文本，调用提示词与隐私适配器，返回统一风险事件、风险分和处置决定；Vue 页面展示结果；pytest 验证放行、脱敏和阻断三条路径。

## Active Protection Boundary

实时链路采用双向检查：用户输入进入模型前调用 `POST /api/v1/security/scan`；模型回答返回用户前调用 `POST /api/v1/security/scan-output`，检查隐私、密钥、系统提示泄露、危险链接和执行指令。文件进入后续知识库前调用 `POST /api/v1/files/scan`，由 YARA、ClamAV 与扩展名策略共同判定。

统一入口 `POST /api/v1/gateway/chat` 将角色权限、输入防护、模型提供方和输出防护编排为顺序执行的安全网关。任何阶段拒绝或异常都会停止后续链路；模型提供方通过适配器隔离，默认使用可复现的演示提供方，也可切换到 Ollama 或云端 OpenAI 兼容 API。每次输入与输出检测继续写入脱敏审计，高风险事件同步进入告警中心。

身份边界由本地合成账号认证实现：scrypt 保存密码摘要，HMAC-SHA256 签名短期访问令牌，SQLite 保存可撤销会话。网关从认证上下文注入用户编号、角色和范围，不接受客户端自报身份；安全管理员接口通过 FastAPI 依赖统一执行角色检查。后续接入学校统一身份平台时替换认证适配器，业务授权和网关链路保持不变。

安全分析层从脱敏审计与告警数据库生成只读聚合快照，提供态势分、七日趋势、决策分布、告警等级/来源和 Top 风险。导出层输出带 UTF-8 BOM 的 CSV 及自包含、可打印的 HTML 报告；不导出原始提示词、安全预览或文件内容，所有分析和导出接口仅允许安全管理员访问。

## Security Notes

- 第三方结果不得直接决定业务权限，最终处置由自研风险融合层完成。
- 默认不记录完整敏感输入；测试数据必须虚构。
- 生产化前需要补齐身份认证、审计留存、密钥管理和依赖漏洞扫描。

## Validation

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
cd apps/web
pnpm build
```
