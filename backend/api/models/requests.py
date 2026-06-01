from pydantic import BaseModel
from typing import Optional, Literal


class QueryRequest(BaseModel):
    """Natural language query request from Chat Panel"""
    text: str


class ChaosEngineConfig(BaseModel):
    """Chaos Engine configuration from Admin Panel"""
    seed: Optional[int] = None
    event_set_size: Optional[int] = None


class DetectorConfig(BaseModel):
    """Detector configuration from Admin Panel"""
    confidence_threshold: float


class PlaybookConfig(BaseModel):
    """Playbook configuration from Admin Panel"""
    name: str
    content: dict
