from functools import lru_cache

from app.integrations.output_guard import OutputGuardAdapter
from app.integrations.presidio import PresidioAdapter
from app.models.policy import SecurityPolicy
from app.models.security import Decision, ScanRequest, ScanResponse


class OutputSecurityOrchestrator:
    def __init__(self) -> None:
        self.output_guard = OutputGuardAdapter()
        self.pii = PresidioAdapter()

    async def scan(
        self, payload: ScanRequest, policy: SecurityPolicy | None = None
    ) -> ScanResponse:
        policy = policy or SecurityPolicy()
        events = [
            *await self.output_guard.scan(payload.text),
            *await self.pii.scan(payload.text),
        ]
        risk_score = min(100, max((event.score for event in events), default=0))
        hard_block = any(
            event.detector == self.output_guard.name
            and event.score >= policy.output_block_threshold
            for event in events
        )
        has_pii = any(event.detector == self.pii.name for event in events)
        decision = (
            Decision.BLOCK
            if hard_block
            else Decision.REDACT
            if has_pii
            else Decision.ALLOW
        )
        sanitized = self.pii.redact(payload.text) if has_pii else None
        return ScanResponse(
            decision=decision,
            risk_score=risk_score,
            events=events,
            sanitized_text=sanitized,
            adapters={"output_guard": "active", "presidio": "active"},
        )


@lru_cache
def get_output_security_orchestrator() -> OutputSecurityOrchestrator:
    return OutputSecurityOrchestrator()
