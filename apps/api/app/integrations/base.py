from typing import Protocol

from app.models.security import RiskEvent


class TextSecurityAdapter(Protocol):
    name: str

    async def scan(self, text: str) -> list[RiskEvent]: ...
