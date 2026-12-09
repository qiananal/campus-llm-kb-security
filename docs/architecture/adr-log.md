# Architecture Decision Log

| ID | Decision | Status | Rationale | Consequences |
| --- | --- | --- | --- | --- |
| ADR-001 | MVP 使用模块化单体 | Accepted | 适合小团队与竞赛周期 | 后续按压力和所有权拆分服务 |
| ADR-002 | FastAPI + Vue 3 | Accepted | 团队易上手，适合 API 与可视化 | 维护 Python 和 Node 两套环境 |
| ADR-003 | PostgreSQL + pgvector | Accepted | 统一关系数据、审计和向量检索 | 大规模检索后再评估专用向量库 |
| ADR-004 | 第三方组件只通过适配器调用 | Accepted | 避免污染上游源码并便于升级 | 需要维护统一事件模型 |
| ADR-005 | Promptfoo 仅用于离线测试 | Accepted | 避免增加实时请求延迟 | 测试结果需导入自研看板 |
