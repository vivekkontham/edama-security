import re
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, HttpUrl, field_validator, model_validator

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _validate_email_str(v: str) -> str:
    val = v.strip().lower()
    if not EMAIL_RE.match(val):
        raise ValueError("Please provide a valid work email address.")
    return val


def _validate_strong_password(v: str) -> str:
    if len(v) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not re.search(r"[A-Za-z]", v) or not re.search(r"[0-9\W_]", v):
        raise ValueError("Password must include at least one letter and one number or symbol.")
    return v


class GitConfig(BaseModel):
    url: HttpUrl = Field(..., description="Git repository HTTPS URL")
    branch: str = Field(default="main", description="Branch to scan")
    username: Optional[str] = Field(default=None, description="Git username (for private repos)")
    token: Optional[str] = Field(default=None, description="Git Personal Access Token or password")


class DockerConfig(BaseModel):
    image: str = Field(..., description="Container image reference, e.g., nginx:alpine or registry.io/org/app:1.0")
    registry_url: Optional[str] = Field(default=None, description="Optional private registry URL")
    username: Optional[str] = Field(default=None, description="Registry username")
    password: Optional[str] = Field(default=None, description="Registry password or token")


class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=80, description="Display name of the project")
    app_tag: Optional[str] = Field(
        default=None,
        max_length=64,
        pattern=r"^[a-zA-Z0-9._-]+$",
        description="Identifier used for scan tags (auto-generated from name if omitted)",
    )
    description: Optional[str] = Field(default=None, max_length=400)
    owner: Optional[str] = Field(default=None, max_length=80)
    git_url: Optional[HttpUrl] = Field(default=None)
    git_branch: str = Field(default="main", max_length=100)
    docker_image: Optional[str] = Field(default=None, max_length=255)
    web_url: Optional[HttpUrl] = Field(default=None)


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=80)
    description: Optional[str] = Field(default=None, max_length=400)
    owner: Optional[str] = Field(default=None, max_length=80)
    git_url: Optional[HttpUrl] = Field(default=None)
    git_branch: Optional[str] = Field(default=None, max_length=100)
    docker_image: Optional[str] = Field(default=None, max_length=255)
    web_url: Optional[HttpUrl] = Field(default=None)


class ScanRequest(BaseModel):
    project_id: Optional[str] = Field(default=None, description="Optional Project ID linking this scan")
    app_tag: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$",
                         description="Unique application identifier (alphanumeric, -, _, .)")
    git: Optional[GitConfig] = None
    docker: Optional[DockerConfig] = None
    web_url: Optional[HttpUrl] = Field(default=None, description="Target web application URL for DAST")
    cron_schedule: Optional[str] = Field(
        default=None,
        description="Optional 5-field cron expression for recurrent scans, e.g., '0 2 * * *' (daily at 2 AM)"
    )

    @model_validator(mode="after")
    def validate_at_least_one_target(self) -> "ScanRequest":
        if not (self.git or self.docker or self.web_url):
            raise ValueError("At least one scan target (git, docker, or web_url) must be provided.")
        return self


class NormalizedFinding(BaseModel):
    id: Optional[str] = None
    scanner: str
    domain: str  # SAST, SCA, IAC, CONTAINER, DAST
    rule_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    location: str
    description: str
    standards: List[str] = Field(default_factory=list)
    remediation: Optional[str] = None
    confidence: Optional[str] = None
    impact: Optional[str] = None
    likelihood: Optional[str] = None
    cvss: Optional[Dict[str, Any]] = None
    package: Optional[Dict[str, Any]] = None
    code_location: Optional[Dict[str, Any]] = None
    dast_details: Optional[Dict[str, Any]] = None
    iac_details: Optional[Dict[str, Any]] = None
    references: List[str] = Field(default_factory=list)
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)


class SetupAdminRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)
    consent_accepted: bool = Field(default=False)
    analytics_consent: bool = Field(default=False)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email_str(v)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return _validate_strong_password(v)

    @field_validator("consent_accepted")
    @classmethod
    def check_consent(cls, v: bool) -> bool:
        if not v:
            raise ValueError("You must accept the Privacy Policy and Terms & Conditions to continue.")
        return v


class LoginRequest(BaseModel):
    otp: str = Field(default="", pattern=r"^(?:[0-9]{6}|[a-f0-9]{24})?$")
    username: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)
    invite_token: Optional[str] = Field(default=None)
    consent_accepted: bool = Field(default=False)
    analytics_consent: bool = Field(default=False)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email_str(v)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return _validate_strong_password(v)

    @field_validator("consent_accepted")
    @classmethod
    def check_consent(cls, v: bool) -> bool:
        if not v:
            raise ValueError("Form consent is required: please accept the Privacy Policy and Terms & Conditions.")
        return v


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="developer")
    assigned_projects: List[str] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=80)
    role: Optional[str] = Field(default=None)
    is_active: Optional[bool] = Field(default=None)
    assigned_projects: Optional[List[str]] = Field(default=None)
    onboarding_completed: Optional[bool] = Field(default=None)


class InviteCreateRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    role: str = Field(default="developer")
    assigned_projects: List[str] = Field(default_factory=list)
    expires_hours: int = Field(default=72, ge=1, le=720)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class VulnerabilityTriageRequest(BaseModel):
    status: Optional[str] = Field(default=None)
    assignee: Optional[str] = Field(default=None, max_length=80)
    triage_note: Optional[str] = Field(default=None, max_length=1000)


class LLMConfigUpdateRequest(BaseModel):
    base_url: Optional[str] = Field(default=None, max_length=255)
    model: Optional[str] = Field(default=None, max_length=120)
    api_key: Optional[str] = Field(default=None, max_length=255)
    timeout_seconds: Optional[float] = Field(default=None, ge=10, le=600)
    max_tokens: Optional[int] = Field(default=None, ge=200, le=16000)
    temperature: Optional[float] = Field(default=None, ge=0.0, le=1.5)
    num_ctx: Optional[int] = Field(default=None, ge=512, le=32768)


class RiskReviewUpdateRequest(BaseModel):
    review_status: Optional[str] = Field(default=None)
    reviewer_notes: Optional[str] = Field(default=None, max_length=3000)
    business_owner: Optional[str] = Field(default=None, max_length=120)
    treatment_decision: Optional[str] = Field(default=None, max_length=64)
    target_sla_date: Optional[str] = Field(default=None, max_length=32)


class ThreatIntelSyncRequest(BaseModel):
    days_back: int = Field(default=14, ge=1, le=60)
    include_kev: bool = Field(default=True)
    include_nvd: bool = Field(default=True)
    include_osv: bool = Field(default=True)
    keyword: Optional[str] = Field(default=None, max_length=120)


class ConsentUpdateRequest(BaseModel):
    terms_accepted: bool = Field(default=True)
    privacy_accepted: bool = Field(default=True)
    necessary_cookies: bool = Field(default=True)
    analytics_cookies: bool = Field(default=False)
    policy_version: str = Field(default="2026.1", max_length=32)


class AnalyticsEventRequest(BaseModel):
    event_name: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._:-]+$")
    view_name: Optional[str] = Field(default=None, max_length=64, pattern=r"^[a-zA-Z0-9._:-]+$")
    metadata: Optional[Dict[str, Any]] = Field(default=None)
