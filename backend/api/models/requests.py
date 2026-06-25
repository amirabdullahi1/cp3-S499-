from pydantic import BaseModel, Field
from typing import Optional


class QueryRequest(BaseModel):
    """Natural language query request from Chat Panel"""
    text: str


class ChaosConfigurationRequest(BaseModel):
    """Chaos Engine configuration from Admin Panel"""
    configuration: str
    seed: str
    event_set_size: str


class UpdateDetectorConfidenceThresholdRequest(BaseModel):
    """Detector configuration from Admin Panel"""
    # Bounds per the OpenAPI spec (UpdateDetectorConfidenceThresholdRequest).
    confidence_threshold: float = Field(ge=0.0, le=1.0)


class AddUpdateSecurityPlaybookRequest(BaseModel):
    """Playbook configuration from Admin Panel"""
    name: str
    content: dict
