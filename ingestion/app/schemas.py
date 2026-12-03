"""Pydantic v2 request and response schemas for ingestion-worker."""

from typing import Literal

from pydantic import BaseModel, Field


class PageSpan(BaseModel):
    page: int
    char_start: int
    char_end: int
    section_path: str = ""


class ParsedChunk(BaseModel):
    chunk_index: int
    section_path: str = ""
    page_number: int | None = None
    content_text: str
    search_text: str
    char_start: int = 0
    char_end: int = 0


class ExtractedEntity(BaseModel):
    entity_type: str
    canonical_name: str
    alias_of_name: str = ""
    chunk_index: int = 0


class ExtractedEdge(BaseModel):
    from_type: str
    from_name: str
    to_type: str
    to_name: str
    relation_type: str
    weight: float = 1.0


class ParseResponse(BaseModel):
    raw_content: str
    pages: list[PageSpan] = Field(default_factory=list)
    chunks: list[ParsedChunk] = Field(default_factory=list)
    entities: list[ExtractedEntity] = Field(default_factory=list)
    edges: list[ExtractedEdge] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class EmbedRequest(BaseModel):
    texts: list[str] = Field(min_length=1, max_length=256)
    purpose: Literal["query", "passage"] = "passage"


class EmbedResponse(BaseModel):
    vectors: list[list[float]]
    provider: str
    model: str
    dimensions: int


class QueryAnalyzeRequest(BaseModel):
    query: str = Field(min_length=1, max_length=4000)


class QueryAnalyzeResponse(BaseModel):
    lemmas: list[str] = Field(default_factory=list)
    terms: list[str] = Field(default_factory=list)
