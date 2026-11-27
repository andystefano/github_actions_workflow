"""Modelos compartidos del escáner."""

from __future__ import annotations

from typing import Literal
from urllib.parse import quote, unquote

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from cve_scanner.severity import normalize_severity

EXPLOITABILITY = ("likely", "possible", "unlikely", "unknown")
ExploitabilityRating = Literal["likely", "possible", "unlikely", "unknown"]


class Snippet(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str
    excerpt: str


class Finding(BaseModel):
    """Un hallazgo ya normalizado, venga de la fuente que venga."""

    model_config = ConfigDict(extra="ignore")

    repo: str
    vuln_id: str
    aliases: list[str] = Field(default_factory=list)
    package: str
    installed_version: str = ""
    fixed_version: str | None = None
    package_present: bool = True
    vulnerable: bool = True
    severity: str = "unknown"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe: list[str] = Field(default_factory=list)
    epss: float | None = None
    summary: str = ""
    details: str = ""
    manifest: str | None = None
    references: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    ecosystem: str | None = None
    snippets: list[Snippet] = Field(default_factory=list)

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str) -> str:
        return normalize_severity(label=value)

    def key(self) -> str:
        return finding_key(self.repo, self.vuln_id, self.package)

    def all_ids(self) -> set[str]:
        return {item.strip().upper() for item in [self.vuln_id, *self.aliases] if item and item.strip()}


class Exploitability(BaseModel):
    model_config = ConfigDict(extra="ignore")

    rating: ExploitabilityRating
    justification: str = ""

    @field_validator("rating", mode="before")
    @classmethod
    def _rating(cls, value: str) -> str:
        normalized = str(value).strip().lower()
        if normalized not in EXPLOITABILITY:
            raise ValueError("rating inválido")
        return normalized


class ClaudeAnalysis(BaseModel):
    """Salida que pedimos a Claude. Solo texto validado, nunca acciones."""

    model_config = ConfigDict(extra="ignore")

    summary: str
    why_vulnerable: str
    exploitability_in_our_code: Exploitability
    is_fixed_explanation: str = ""
    remediation_steps: list[str] = Field(default_factory=list)
    upgrade_command: str = ""
    references: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _coerce_exploitability(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        raw = data.get("exploitability_in_our_code")
        if isinstance(raw, str):
            justification = data.get("exploitability_justification") or data.get("justification") or ""
            data["exploitability_in_our_code"] = {
                "rating": raw,
                "justification": justification,
            }
        return data


class StateEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    state: Literal["open", "resolved"]
    installed_version: str = ""
    fixed_version: str | None = None
    severity: str = "unknown"
    analysis_hash: str
    issue_number: int | None = None


class CveCacheEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    summary: str
    why_vulnerable: str
    references: list[str] = Field(default_factory=list)
    source_hash: str


class ScanState(BaseModel):
    model_config = ConfigDict(extra="ignore")

    findings: dict[str, StateEntry] = Field(default_factory=dict)
    cve_cache: dict[str, CveCacheEntry] = Field(default_factory=dict)


class RepoResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    repo: str
    findings: list[Finding] = Field(default_factory=list)
    packages: list[dict[str, str]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    misconfig_count: int = 0
    inventory_complete: bool = False


class BatchResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    batch_id: str
    repos: list[RepoResult] = Field(default_factory=list)


def finding_key(repo: str, vuln_id: str, package: str) -> str:
    """Clave estable. Cada parte va codificada para que el paquete pueda contener `/`."""
    return "/".join(
        [
            quote(repo, safe=""),
            quote(vuln_id, safe=""),
            quote(package, safe=""),
        ]
    )


def split_key(key: str) -> tuple[str, str, str]:
    repo, vuln_id, package = key.split("/", 2)
    return unquote(repo), unquote(vuln_id), unquote(package)


def marker_for(key: str) -> str:
    return f"<!-- cve-scanner:key={key} -->"


def canonical_vuln_id(vuln_id: str, aliases: list[str] | None = None) -> str:
    """Prefiere un CVE. Si no hay, usa el GHSA. Si no hay ninguno, deja el id original."""
    candidates = [vuln_id, *(aliases or [])]
    cves = sorted({item.strip().upper() for item in candidates if item and item.upper().startswith("CVE-")})
    if cves:
        return cves[0]
    ghsas = sorted({item.strip().upper() for item in candidates if item and item.upper().startswith("GHSA-")})
    if ghsas:
        return ghsas[0]
    return vuln_id.strip()
