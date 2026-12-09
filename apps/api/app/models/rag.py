from typing import Literal

from pydantic import BaseModel, Field

Visibility = Literal["public", "teacher", "admin", "private"]


class KnowledgeBaseCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    visibility: Visibility = "public"


class RagQueryRequest(BaseModel):
    question: str = Field(min_length=1, max_length=5000)
    knowledge_base_id: str | None = None
    top_k: int = Field(default=5, ge=1, le=10)


class DemoImportRequest(BaseModel):
    knowledge_base_id: str
    directory: str = "demo_documents"
    filenames: list[str] = Field(default_factory=list, max_length=50)
    max_pages: int = Field(default=50, ge=1, le=300)
