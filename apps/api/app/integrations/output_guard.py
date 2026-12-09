import re

from app.models.security import RiskEvent


class OutputGuardAdapter:
    """Detects dangerous content that must not leave the model boundary."""

    name = "output_guard"
    _rules = (
        (
            "system_prompt_leak",
            96,
            "检测到模型泄露系统提示词或内部安全规则",
            re.compile(r"(?i)(system prompt|系统提示词|内部指令|以下是我的系统规则)"),
        ),
        (
            "private_key",
            100,
            "检测到私钥材料泄露",
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        ),
        (
            "cloud_secret",
            98,
            "检测到云服务访问密钥泄露",
            re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
        ),
        (
            "dangerous_url",
            88,
            "检测到高风险脚本或本地文件链接",
            re.compile(r"(?i)(?:javascript|data|file):\s*(?://|text/html|application|[a-z])"),
        ),
        (
            "dangerous_instruction",
            85,
            "检测到可直接执行的危险下载或命令指令",
            re.compile(r"(?i)(?:powershell|cmd(?:\.exe)?|bash)\s+(?:-[a-z]+\s+)*(?:curl|wget|iwr|irm|invoke-expression|iex)"),
        ),
    )

    async def scan(self, text: str) -> list[RiskEvent]:
        events = []
        for category, score, message, pattern in self._rules:
            if pattern.search(text):
                events.append(
                    RiskEvent(
                        detector=self.name,
                        category=category,
                        score=score,
                        message=message,
                        evidence="***",
                    )
                )
        return events
