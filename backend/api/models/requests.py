from pydantic import BaseModel, Field
from typing import Optional
from enum import Enum


class ChatMessage(BaseModel):
    """A single turn in a conversation (prior context for multi-turn chat)."""
    role: str  # "user" or "assistant"
    content: str


class QueryRequest(BaseModel):
    """Natural language query request from Chat Panel"""
    text: str
    history: Optional[list[ChatMessage]] = None

class UpdateDetectorConfidenceThresholdRequest(BaseModel):
    """Detector configuration from Admin Panel"""
    # Bounds per the OpenAPI spec (UpdateDetectorConfidenceThresholdRequest).
    confidence_threshold: float = Field(ge=0.0, le=1.0)


class AddUpdateSecurityPlaybookRequest(BaseModel):
    """Playbook configuration from Admin Panel"""
    name: str
    content: dict

# --- POST /chaos-engine -------------------------------------------------------

class ChaosConfigurationRequest(BaseModel):
    """Chaos Engine configuration from Admin Panel"""
    configuration: str
    seed: str
    event_set_size: str

# --- POST /logs/load -------------------------------------------------------

# Log loading request for corpus file
# Handling batches of log events for processing - See open_api_endpoints.yaml for details on the expected structure of the request body.
class LogActionEnum(str, Enum):
    login = "login"
    logout = "logout"
    file_access = "file_access"
    file_download = "file_download"
    file_upload = "file_upload"
    ssh_connect = "ssh_connect"
    sudo_exec = "sudo_exec"
    role_change = "role_change"

class LogStatusEnum(str, Enum):
    success = "success"
    failure = "failure"

class LogEvent(BaseModel):
    """Log event structure for processing"""
    timestamp: str
    event_id: str
    source_ip: str
    user_id: str
    department: str
    seniority: str
    action: LogActionEnum
    resource: str
    status: LogStatusEnum
    session_id: str

class LogLoadingRequest(BaseModel):
    """Request structure for loading log events from a corpus file"""
    events: list[LogEvent]
