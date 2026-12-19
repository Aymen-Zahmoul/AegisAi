"""Data models shared across AegisAI."""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


class Service(BaseModel):
    """One service of a Compose file, reduced to the security-relevant fields."""

    name: str
    image: str | None = None
    has_build: bool = False
    user: str | None = None
    privileged: bool = False
    ports: list[str] = Field(default_factory=list)
    volumes: list[str] = Field(default_factory=list)
    cap_add: list[str] = Field(default_factory=list)
    network_mode: str | None = None
    environment: dict[str, str] = Field(default_factory=dict)
    read_only: bool = False
    security_opt: list[str] = Field(default_factory=list)
    pid: str | None = None
    ipc: str | None = None
    userns_mode: str | None = None
    cgroup: str | None = None
    devices: list[str] = Field(default_factory=list)


class Asset(BaseModel):
    """What was scanned."""

    source: str
    services: list[Service]


class Finding(BaseModel):
    """A fact produced by the rule engine. Evidence is mandatory."""

    id: str  # unique: "<rule_id>:<service>"
    rule_id: str
    title: str
    severity: Severity
    service: str
    evidence: str = Field(min_length=1)
    standard_ref: str
    remediation: str


class Priority(BaseModel):
    """One prioritized item in the AI analysis."""

    finding_ids: list[str]
    risk: Severity
    why: str
    fix: str


class AIAnalysis(BaseModel):
    summary: str
    priorities: list[Priority]
    trace: list[dict] = Field(default_factory=list)  # the agent's steps: which tool it called and what it learned
