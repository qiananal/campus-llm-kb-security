# LLM Guard 独立检测服务

该服务使用真实 `PromptInjection V2` ONNX 模型，并与主 API 的 Presidio 环境隔离。
模型和 Hugging Face 缓存统一保存在项目根目录的 `models/huggingface`。

启动：`.\scripts\llm-guard.ps1`

首次启动前初始化模型：`.\scripts\warmup-llm-guard.ps1`
