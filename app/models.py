from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class StrictLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"


class ActionType(str, Enum):
    detect_only = "detect_only"
    detect_and_mask = "detect_and_mask"


class DetectionEngine(str, Enum):
    auto = "auto"
    rule = "rule"
    presidio = "presidio"
    llm = "llm"


class Finding(BaseModel):
    entity_type: str
    start: int
    end: int
    score: float
    text_fragment: str
    reason: str


class ReviewRequest(BaseModel):
    doc_id: str = Field(..., description="Unique document identifier")
    text: str = Field(..., min_length=1, description="Content to review")
    language: str = Field(default="zh-CN")
    scene: Optional[str] = Field(default="general")
    strict_level: StrictLevel = Field(default=StrictLevel.medium)
    entity_types: Optional[List[str]] = Field(default=None)
    action: ActionType = Field(default=ActionType.detect_and_mask)
    detection_engine: DetectionEngine = Field(default=DetectionEngine.auto)
    source_system: Optional[str] = None
    operator: Optional[str] = None


class AuditInfo(BaseModel):
    rule_version: str
    model_version: str
    latency_ms: int


class ReviewResponse(BaseModel):
    decision: str
    risk_level: str
    findings: List[Finding]
    masked_text: Optional[str]
    audit: AuditInfo


class BatchItemResult(BaseModel):
    doc_id: str
    decision: str
    risk_level: str
    finding_count: int
    masked_text: Optional[str]


class BatchReviewResponse(BaseModel):
    job_id: str
    total: int
    high: int
    medium: int
    low: int
    results: List[BatchItemResult]
    export_json: str
    export_csv: str


class PolicyRuleHit(BaseModel):
    rule_id: str
    title: str
    basis: str
    risk_level: str
    recommended_action: str
    content: str
    score: int


class StructuredSampleHit(BaseModel):
    row_index: int
    value_preview: str
    findings: List[Finding]


class StructuredColumnResult(BaseModel):
    column_name: str
    asset_type: str
    sensitivity_level: str
    risk_level: str
    detected_entities: List[str]
    name_signals: List[str]
    sample_count: int
    sample_hits: List[StructuredSampleHit]


class StructuredTableResult(BaseModel):
    table_name: str
    row_count: int
    decision: str = "review"
    overall_risk_level: str
    recommendation: str
    recommended_actions: List[str] = Field(default_factory=list)
    columns: List[StructuredColumnResult]
    llm_summary: Optional[str] = None
    compliance_basis: List[str] = Field(default_factory=list)
    policy_hits: List[PolicyRuleHit] = Field(default_factory=list)
    llm_used: bool = False


class StructuredReviewResponse(BaseModel):
    source_name: str
    statement_count: int
    table_count: int
    decision: str = "review"
    overall_risk_level: str
    recommendation: str
    tables: List[StructuredTableResult]


class MySQLConnectionConfig(BaseModel):
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=3306, ge=1, le=65535)
    user: str
    password: str = Field(default="")
    database: Optional[str] = None


class MySQLSetupDemoRequest(MySQLConnectionConfig):
    database_name: str = Field(default="privacy_demo")


class MySQLCatalogRequest(MySQLConnectionConfig):
    include_system: bool = Field(default=False)


class MySQLTableRequest(MySQLConnectionConfig):
    database: str
    table: str
    limit: int = Field(default=20, ge=1, le=500)


class MySQLTableScanRequest(MySQLTableRequest):
    use_llm: bool = Field(default=True)
    scene: str = Field(default="database_export")
    task_name: Optional[str] = None
    dimensions: Optional[List[str]] = None
    history_id: Optional[str] = None


class ServerScanMySQLTarget(BaseModel):
    database: str
    tables: Optional[List[str]] = None


class RemoteServerConfig(BaseModel):
    host: str
    port: int = Field(default=22, ge=1, le=65535)
    username: str
    password: str = Field(default="")
    root_path: str
    connect_timeout: int = Field(default=10, ge=1, le=120)
    strict_host_key_checking: bool = Field(default=False)


class ServerScanMySQLConfig(MySQLConnectionConfig):
    include_system: bool = Field(default=False)
    targets: Optional[List[ServerScanMySQLTarget]] = None
    limit_per_table: int = Field(default=200, ge=1, le=500)
    use_llm: bool = Field(default=True)
    scene: str = Field(default="database_export")


class ServerScanRequest(BaseModel):
    task_name: Optional[str] = None
    history_id: Optional[str] = None
    root_path: Optional[str] = None
    remote_server: Optional[RemoteServerConfig] = None
    recursive: bool = Field(default=True)
    max_files: int = Field(default=200, ge=1, le=5000)
    exclude_dirs: List[str] = Field(
        default_factory=lambda: [".git", ".omx", "__pycache__", "model", "outputs", "uploads"]
    )
    include_suffixes: Optional[List[str]] = None
    dimensions: Optional[List[str]] = None
    strict_level: StrictLevel = Field(default=StrictLevel.medium)
    detection_engine: DetectionEngine = Field(default=DetectionEngine.auto)
    enable_ocr: bool = Field(default=False)
    ocr_engine: str = Field(default="paddleocr")
    structured_use_llm: bool = Field(default=False)
    mysql: Optional[ServerScanMySQLConfig] = None
    write_report: bool = Field(default=True)


class ServerScanSummary(BaseModel):
    total_resources: int
    scanned_resources: int
    high_risk: int
    medium_risk: int
    low_risk: int
    block_count: int
    review_count: int
    pass_count: int
    error_count: int


class ServerScanResourceResult(BaseModel):
    resource_id: str
    source_kind: str
    resource_type: str
    decision: str
    risk_level: str
    finding_count: int = 0
    summary: str
    reasons: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    risk_counts: Dict[str, int] = Field(default_factory=lambda: {"high": 0, "medium": 0, "low": 0})
    rule_hit_counts: Dict[str, int] = Field(default_factory=dict)
    finding_samples: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ServerScanError(BaseModel):
    resource_id: str
    source_kind: str
    error: str


class ServerScanResponse(BaseModel):
    report_id: str
    generated_at: str
    root_path: Optional[str] = None
    requested_dimensions: List[str] = Field(default_factory=list)
    report_file: Optional[str] = None
    summary: ServerScanSummary
    resources: List[ServerScanResourceResult]
    errors: List[ServerScanError] = Field(default_factory=list)


class TransferEndpoint(BaseModel):
    name: str
    host: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    username: Optional[str] = None
    path: Optional[str] = None
    protocol: str = Field(default="file")


class TransferItemRequest(BaseModel):
    item_id: Optional[str] = None
    label: Optional[str] = None
    local_path: Optional[str] = None
    remote_server: Optional[RemoteServerConfig] = None
    remote_path: Optional[str] = None


class TransferItemResult(BaseModel):
    item_id: str
    label: Optional[str] = None
    source_resource_id: str
    decision: str
    risk_level: str
    monitoring_action: str
    finding_count: int
    summary: str
    reasons: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TransferMonitorSummary(BaseModel):
    total_items: int
    scanned_items: int
    high_risk: int
    medium_risk: int
    low_risk: int
    block_count: int
    review_count: int
    allow_count: int
    error_count: int


class TransferMonitorResponse(BaseModel):
    transfer_id: str
    generated_at: str
    source: TransferEndpoint
    target: TransferEndpoint
    requested_dimensions: List[str] = Field(default_factory=list)
    overall_risk_level: str
    overall_decision: str
    recommendation: str
    reasons: List[str] = Field(default_factory=list)
    validation_guide: List[str] = Field(default_factory=list)
    report_file: Optional[str] = None
    summary: TransferMonitorSummary
    items: List[TransferItemResult]
    errors: List[ServerScanError] = Field(default_factory=list)


class TransferMonitorRequest(BaseModel):
    task_name: Optional[str] = None
    history_id: Optional[str] = None
    source: TransferEndpoint
    target: TransferEndpoint
    items: List[TransferItemRequest]
    dimensions: Optional[List[str]] = None
    strict_level: StrictLevel = Field(default=StrictLevel.medium)
    detection_engine: DetectionEngine = Field(default=DetectionEngine.auto)
    enable_ocr: bool = Field(default=False)
    ocr_engine: str = Field(default="paddleocr")
    structured_use_llm: bool = Field(default=False)
    write_report: bool = Field(default=True)


class RuleDraft(BaseModel):
    rule_id: str
    title: str
    source: str
    basis: str
    category: str
    scenes: List[str] = Field(default_factory=list)
    trigger_entities: List[str] = Field(default_factory=list)
    trigger_keywords: List[str] = Field(default_factory=list)
    recommended_action: str
    risk_level: str
    content: str
    confidence: str = "medium"
    evidence: str = ""


class RuleIngestAnalyzeResponse(BaseModel):
    analysis_id: str
    source_name: str
    parser_mode: str = "auto"
    parser_used: str = "heuristic"
    llm_used: bool = False
    text_excerpt: str
    rule_count: int
    drafts: List[RuleDraft]
    warnings: List[str] = Field(default_factory=list)
    draft_file: Optional[str] = None


class RuleIngestApproveRequest(BaseModel):
    analysis_id: Optional[str] = None
    drafts: List[RuleDraft]
    operator: Optional[str] = None


class RuleVersionInfo(BaseModel):
    version_id: str
    created_at: str
    operation: str
    operator: Optional[str] = None
    rule_count: int
    version_file: str


class RuleIngestApproveResponse(BaseModel):
    approved_count: int
    active_rules_file: str
    rule_ids: List[str]
    version: Optional[RuleVersionInfo] = None


class RuleManagementListResponse(BaseModel):
    active_rules_file: str
    rules: List[Dict[str, Any]] = Field(default_factory=list)
    versions: List[RuleVersionInfo] = Field(default_factory=list)


class RuleStatusUpdateRequest(BaseModel):
    enabled: bool
    operator: Optional[str] = None


class RuleDeleteRequest(BaseModel):
    operator: Optional[str] = None


class RuleRollbackRequest(BaseModel):
    version_id: str
    operator: Optional[str] = None


class RuleManagementActionResponse(BaseModel):
    success: bool
    active_rules_file: str
    rule_count: int
    version: Optional[RuleVersionInfo] = None
    message: Optional[str] = None
    version_id: Optional[str] = None
