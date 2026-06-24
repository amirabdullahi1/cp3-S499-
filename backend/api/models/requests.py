from pydantic import BaseModel, Field


class QueryRequest(BaseModel):
    text: str


class UpdateThresholdRequest(BaseModel):
    confidence_threshold: float = Field(ge=0.0, le=1.0)
