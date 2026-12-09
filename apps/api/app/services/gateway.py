import time
from functools import lru_cache

from app.integrations.model_provider import ModelProviderError, build_model_provider
from app.models.access import AccessAction, AccessRequest
from app.models.gateway import GatewayChatRequest, GatewayChatResponse, GatewayTraceStep
from app.models.security import ScanRequest
from app.services.access_control import AccessControlService
from app.services.alerts import AlertStore
from app.services.audit import AuditStore
from app.services.policy import PolicyStore
from app.services.security.orchestrator import SecurityOrchestrator
from app.services.security.output_orchestrator import OutputSecurityOrchestrator


class SecureGatewayService:
    def __init__(self, provider=None) -> None:
        self.provider = provider or build_model_provider()
        self.access = AccessControlService()
        self.input_guard = SecurityOrchestrator()
        self.output_guard = OutputSecurityOrchestrator()
        self.policy = PolicyStore()
        self.audit = AuditStore()
        self.alerts = AlertStore()

    async def chat(self, request: GatewayChatRequest) -> GatewayChatResponse:
        total_started = time.perf_counter()
        trace: list[GatewayTraceStep] = []

        stage_started = time.perf_counter()
        access_request = AccessRequest(
            subject_id=request.subject_id,
            role=request.role,
            action=AccessAction.READ,
            resource_type=request.resource_type,
            owner_id=request.owner_id,
            scopes=request.scopes,
        )
        access = self.access.evaluate(access_request)
        self.alerts.capture_access(access_request, access)
        trace.append(
            self._step(
                "access_control",
                "passed" if access.allowed else "blocked",
                access.decision,
                stage_started,
                access.reason,
            )
        )
        if not access.allowed:
            return self._stopped(trace, total_started, "access_control")

        stage_started = time.perf_counter()
        input_request = ScanRequest(
            text=request.prompt,
            user_role=request.role.value,
            context={"gateway": "true"},
        )
        input_result = await self.input_guard.scan(input_request, self.policy.get())
        self.audit.record(input_request, input_result)
        self.alerts.capture_security(input_result, "gateway_input")
        input_allowed = input_result.decision.value in {"allow", "redact"}
        trace.append(
            self._step(
                "input_guard",
                "passed" if input_allowed else "blocked",
                input_result.decision.value,
                stage_started,
                f"检测到 {len(input_result.events)} 个输入风险事件",
            )
        )
        if not input_allowed:
            return self._stopped(trace, total_started, "input_guard")
        safe_prompt = input_result.sanitized_text or request.prompt
        model_prompt = (
            f"{request.trusted_context}\n当前用户问题：{safe_prompt}"
            if request.trusted_context
            else safe_prompt
        )

        stage_started = time.perf_counter()
        try:
            model_answer = await self.provider.generate(model_prompt)
            trace.append(
                self._step(
                    "model_provider",
                    "passed",
                    "generated",
                    stage_started,
                    f"{model_answer.provider}/{model_answer.model}",
                )
            )
        except ModelProviderError as error:
            trace.append(
                self._step(
                    "model_provider",
                    "error",
                    "error",
                    stage_started,
                    str(error),
                )
            )
            return self._stopped(trace, total_started, "model_provider", decision="error")

        stage_started = time.perf_counter()
        output_request = ScanRequest(
            text=model_answer.text,
            user_role="model_output",
            context={"gateway": "true"},
        )
        output_result = await self.output_guard.scan(output_request, self.policy.get())
        self.audit.record(output_request, output_result)
        self.alerts.capture_security(output_result, "gateway_output")
        output_allowed = output_result.decision.value in {"allow", "redact"}
        trace.append(
            self._step(
                "output_guard",
                "passed" if output_allowed else "blocked",
                output_result.decision.value,
                stage_started,
                f"检测到 {len(output_result.events)} 个输出风险事件",
            )
        )
        if not output_allowed:
            return self._stopped(
                trace,
                total_started,
                "output_guard",
                provider=model_answer.provider,
                model=model_answer.model,
            )
        answer = output_result.sanitized_text or model_answer.text
        return GatewayChatResponse(
            decision=(
                "redact"
                if input_result.sanitized_text or output_result.sanitized_text
                else "allow"
            ),
            answer=answer,
            provider=model_answer.provider,
            model=model_answer.model,
            total_latency_ms=self._elapsed(total_started),
            trace=trace,
        )

    def _stopped(
        self,
        trace: list[GatewayTraceStep],
        started: float,
        stage: str,
        *,
        decision: str = "block",
        provider: str | None = None,
        model: str | None = None,
    ) -> GatewayChatResponse:
        return GatewayChatResponse(
            decision=decision,
            stopped_at=stage,
            provider=provider or getattr(self.provider, "name", "unknown"),
            model=model or getattr(self.provider, "model", "unknown"),
            total_latency_ms=self._elapsed(started),
            trace=trace,
        )

    @classmethod
    def _step(
        cls,
        stage: str,
        status: str,
        decision: str,
        started: float,
        detail: str,
    ) -> GatewayTraceStep:
        return GatewayTraceStep(
            stage=stage,
            status=status,
            decision=decision,
            latency_ms=cls._elapsed(started),
            detail=detail,
        )

    @staticmethod
    def _elapsed(started: float) -> int:
        return round((time.perf_counter() - started) * 1000)


@lru_cache
def get_secure_gateway_service() -> SecureGatewayService:
    return SecureGatewayService()
