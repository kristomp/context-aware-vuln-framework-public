# Defines the internal records used by the whole pipeline


from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Component:
    component_id: str
    name: str
    version: Optional[str] = None
    purl: Optional[str] = None
    supplier: Optional[str] = None


@dataclass
class Vulnerability:
    cve: str
    cvss_score: Optional[float] = None
    cvss_severity: str = "unknown"
    epss_score: Optional[float] = None
    epss_level: str = "unknown"
    kev: bool = False


@dataclass
class Context:
    criticality: str = "unknown"
    exposure: str = "unknown"
    controls: str = "unknown"


@dataclass
class ComponentCVERecord:
    component_id: str
    component_name: str
    component_version: Optional[str]
    purl: Optional[str]

    cve: str

    cvss_score: Optional[float] = None
    cvss_severity: str = "unknown"

    epss_score: Optional[float] = None
    epss_level: str = "unknown"

    kev: bool = False

    criticality: str = "unknown"
    exposure: str = "unknown"
    controls: str = "unknown"

    exploitation_state: str = "unknown"

    decision: str = "unknown"
    vex_status: str = "under_investigation"

    rationale: list[str] = field(default_factory=list)


@dataclass
class DecisionResult:
    decision: str
    exploitation_state: str
    rationale: list[str]