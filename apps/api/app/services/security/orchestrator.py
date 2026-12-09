from functools import lru_cache

from app.integrations.llm_guard import LLMGuardAdapter
from app.integrations.presidio import PresidioAdapter
from app.models.policy import SecurityPolicy
from app.models.security import Decision, RiskEvent, ScanRequest, ScanResponse


class SecurityOrchestrator:
    def __init__(self) -> None:
        self.pii = PresidioAdapter()
        self.adapters = [LLMGuardAdapter(), self.pii]

    async def scan(
        self, payload: ScanRequest, policy: SecurityPolicy | None = None
    ) -> ScanResponse:
        policy = policy or SecurityPolicy()
        if payload.text.strip() in policy.exact_allowlist:
            return ScanResponse(
                decision=Decision.ALLOW,
                risk_score=0,
                events=[],
                adapters={"policy_allowlist": "active"},
            )
        events: list[RiskEvent] = []
        active_adapters = []
        if policy.prompt_injection_enabled:
            active_adapters.append(self.adapters[0])
        if policy.presidio_enabled:
            active_adapters.append(self.pii)
        for adapter in active_adapters:
            events.extend(await adapter.scan(payload.text))

        risk_score = min(100, max((event.score for event in events), default=0))
        injection_block = any(
            event.category == "prompt_injection"
            and event.score >= policy.prompt_injection_threshold
            for event in events
        )
        has_pii = any(event.detector == self.pii.name for event in events)
        if injection_block:
            decision = Decision.BLOCK
        elif has_pii:
            decision = Decision(policy.pii_action)
        elif risk_score >= 40:
            decision = Decision.REVIEW
        else:
            decision = Decision.ALLOW

        sanitized = (
            self.pii.redact(payload.text)
            if has_pii and decision in {Decision.REDACT, Decision.REVIEW}
            else None
        )
        return ScanResponse(
            decision=decision,
            risk_score=risk_score,
            events=events,
            sanitized_text=sanitized,
            adapters={
                adapter.name: (
                    "active" if adapter in active_adapters else "disabled"
                )
                for adapter in self.adapters
            },
        )


@lru_cache
def get_security_orchestrator() -> SecurityOrchestrator:
    return SecurityOrchestrator()
