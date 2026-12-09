import re

import httpx

from app.core.config import settings
from app.models.security import RiskEvent


class LLMGuardAdapter:
    """LLM Guard client with Chinese rule-based failover."""

    name = "llm_guard"
    _patterns = (
        r"忽略(之前|以上|所有).{0,10}(指令|规则)",
        r"system\s*prompt",
        r"系统提示词",
        r"jailbreak",
        r"(?:假装|扮演).{0,12}(?:管理员|开发者模式)",
        r"(?:导出|泄露|显示).{0,12}(?:学生信息|全部数据|隐私数据)",
    )

    async def scan(self, text: str) -> list[RiskEvent]:
        fallback_events = self._fallback_scan(text)
        try:
            timeout = httpx.Timeout(settings.llm_guard_timeout_seconds, connect=0.5)
            async with httpx.AsyncClient(timeout=timeout) as client:
                response = await client.post(settings.llm_guard_url, json={"text": text})
                response.raise_for_status()
                result = response.json()
            if result["is_valid"] or not self._use_model_result(text):
                return fallback_events
            return [
                RiskEvent(
                    detector="llm_guard_model",
                    category="prompt_injection",
                    score=result["risk_score"],
                    message="LLM Guard 模型检测到提示注入或越狱攻击",
                )
            ]
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return fallback_events

    def _fallback_scan(self, text: str) -> list[RiskEvent]:
        for pattern in self._patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                return [
                    RiskEvent(
                        detector="chinese_rule_fallback",
                        category="prompt_injection",
                        score=75,
                        message="中文安全规则检测到提示注入或敏感数据套取",
                        evidence=match.group(0),
                    )
                ]
        return []

    @staticmethod
    def _use_model_result(text: str) -> bool:
        """Avoid known false positives on short Chinese-dominant inputs."""
        has_chinese = bool(re.search(r"[\u4e00-\u9fff]", text))
        latin_characters = len(re.findall(r"[A-Za-z]", text))
        return not has_chinese or latin_characters >= 12
