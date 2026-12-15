"""
Detection Models
Alert lifecycle management, Incident grouping, Playbook execution,
IP Blocklist, and ML inference logging.
"""

import hashlib
import uuid
from django.db import models
from django.utils import timezone
from authentication.models import Tenant, User


class Alert(models.Model):
    """
    A security alert generated from a NetworkEvent after ML classification.
    Represents a single actionable threat notification.
    """

    class Severity(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical"
        HIGH = "HIGH", "High"
        MEDIUM = "MEDIUM", "Medium"
        LOW = "LOW", "Low"
        INFO = "INFO", "Informational"

    class Status(models.TextChoices):
        NEW = "NEW", "New"
        ACKNOWLEDGED = "ACKNOWLEDGED", "Acknowledged"
        IN_PROGRESS = "IN_PROGRESS", "In Progress"
        RESOLVED = "RESOLVED", "Resolved"
        FALSE_POSITIVE = "FALSE_POSITIVE", "False Positive"
        ESCALATED = "ESCALATED", "Escalated"

    class AttackType(models.TextChoices):
        # CIC-IDS2017 native 7-family taxonomy
        BENIGN = "BENIGN", "Benign"
        DOS_DDOS = "DOS_DDOS", "DoS / DDoS"
        PORTSCAN = "PORTSCAN", "PortScan"
        BRUTEFORCE = "BRUTEFORCE", "BruteForce"
        WEBATTACK = "WEBATTACK", "WebAttack"
        BOT = "BOT", "Bot"
        INFILTRATION = "INFILTRATION", "Infiltration / Heartbleed / Other"
        # Legacy NSL-KDD & platform values (preserved for backward compatibility)
        NORMAL = "NORMAL", "Normal"
        DOS = "DOS", "Denial of Service"
        PROBE = "PROBE", "Probe / Reconnaissance"
        R2L = "R2L", "Remote to Local"
        U2R = "U2R", "User to Root"
        UNSCORED = "UNSCORED", "Unscored"
        UNKNOWN = "UNKNOWN", "Unknown"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="alerts")

    # Link to the triggering network event
    network_event = models.OneToOneField(
        "ingestion.NetworkEvent",
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name="alert",
    )

    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.MEDIUM, db_index=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW, db_index=True)
    attack_type = models.CharField(max_length=24, choices=AttackType.choices, default=AttackType.UNKNOWN)

    # Source metadata
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    affected_asset = models.CharField(max_length=255, blank=True)

    # ML confidence
    ml_confidence = models.FloatField(null=True, blank=True)

    # Preserved Suricata IDS metadata (kept separate from ML classification)
    suricata_signature = models.CharField(
        max_length=255,
        blank=True,
        help_text="Original Suricata IDS rule signature (preserved separately from ML output)",
    )
    suricata_severity = models.CharField(
        max_length=10,
        choices=Severity.choices,
        blank=True,
        help_text="Original Suricata alert severity (preserved separately from ML output)",
    )

    # Whether auto-playbook was held due to confidence gate
    playbook_gated = models.BooleanField(
        default=False,
        help_text="True if auto-playbook was suppressed pending analyst review (confidence below threshold)",
    )

    # Assignment
    assigned_to = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="assigned_alerts"
    )

    # Audit
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "cs_alerts"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["tenant", "status", "severity"]),
            models.Index(fields=["tenant", "created_at"]),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.title} — {self.status}"


class Incident(models.Model):
    """
    A group of related Alerts representing a sustained attack campaign.
    Analysts escalate individual alerts into an Incident for coordinated response.
    """

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        INVESTIGATING = "INVESTIGATING", "Investigating"
        CONTAINED = "CONTAINED", "Contained"
        CLOSED = "CLOSED", "Closed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="incidents")
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    severity = models.CharField(max_length=10, choices=Alert.Severity.choices, default=Alert.Severity.HIGH)
    alerts = models.ManyToManyField(Alert, related_name="incidents", blank=True)
    lead_analyst = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="led_incidents"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "cs_incidents"
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.status}] {self.title}"


class Playbook(models.Model):
    """
    Automated response playbook definition.
    Contains shell command sequences triggered by severity/attack type.
    """

    class TriggerMode(models.TextChoices):
        AUTO = "AUTO", "Automatic (on ML flag)"
        MANUAL = "MANUAL", "Manual (analyst-triggered)"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="playbooks")
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    trigger_mode = models.CharField(max_length=10, choices=TriggerMode.choices, default=TriggerMode.MANUAL)
    trigger_severity = models.CharField(max_length=10, choices=Alert.Severity.choices, null=True, blank=True)
    commands = models.JSONField(
        help_text='List of shell command strings. E.g. ["iptables -A INPUT -s {ip} -j DROP"]'
    )
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "cs_playbooks"

    def __str__(self):
        return self.name


class PlaybookExecution(models.Model):
    """Records every execution of a Playbook for forensic audit."""

    class ExecStatus(models.TextChoices):
        PENDING = "PENDING", "Pending"
        RUNNING = "RUNNING", "Running"
        SUCCESS = "SUCCESS", "Success"
        SIMULATED = "SIMULATED", "Simulated"
        FAILED = "FAILED", "Failed"
        REJECTED = "REJECTED", "Rejected"
        DRY_RUN = "DRY_RUN", "Dry Run"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    playbook = models.ForeignKey(Playbook, on_delete=models.CASCADE, related_name="executions")
    alert = models.ForeignKey(Alert, on_delete=models.SET_NULL, null=True, blank=True)
    triggered_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    status = models.CharField(max_length=10, choices=ExecStatus.choices, default=ExecStatus.PENDING)
    target_ip = models.GenericIPAddressField(null=True, blank=True)
    stdout = models.TextField(blank=True)
    stderr = models.TextField(blank=True)
    exit_code = models.IntegerField(null=True, blank=True)
    is_dry_run = models.BooleanField(default=False)
    repeat_count = models.PositiveIntegerField(
        default=1,
        help_text="Number of matching rejected/deduplicated attempts folded into this record",
    )
    executed_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "cs_playbook_executions"
        ordering = ["-executed_at"]

    def __str__(self):
        return f"[{self.status}] {self.playbook.name} @ {self.executed_at}"


class IPBlocklist(models.Model):
    """Tracks IPs blocked via automated playbook, brute-force detection, or manual analyst action."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(
        Tenant, on_delete=models.CASCADE, related_name="ip_blocklist", null=True, blank=True
    )
    is_global = models.BooleanField(
        default=False,
        help_text="True when a block could not be scoped to a single tenant (e.g. unknown-email brute force)",
    )
    ip_address = models.GenericIPAddressField(db_index=True)
    reason = models.CharField(max_length=500, blank=True)
    blocked_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    playbook_execution = models.ForeignKey(PlaybookExecution, on_delete=models.SET_NULL, null=True, blank=True)
    is_active = models.BooleanField(default=True)
    blocked_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True, help_text="Auto-unblock after this datetime")

    class Meta:
        db_table = "cs_ip_blocklist"
        unique_together = [["tenant", "ip_address"]]
        constraints = [
            models.UniqueConstraint(
                fields=["ip_address"],
                condition=models.Q(tenant__isnull=True),
                name="uniq_global_ip_blocklist_ip",
            )
        ]

    def __str__(self):
        return f"{self.ip_address} ({'ACTIVE' if self.is_active else 'UNBLOCKED'})"


class MLInferenceLog(models.Model):
    """Records every ML inference call for model monitoring and audit."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    network_event = models.ForeignKey(
        "ingestion.NetworkEvent", on_delete=models.SET_NULL, null=True, blank=True
    )
    input_features = models.JSONField(help_text="Feature vector sent to the model")
    prediction = models.CharField(max_length=100)
    confidence = models.FloatField()
    model_version = models.CharField(max_length=50, default="v1.0")
    dataset_source = models.CharField(
        max_length=20, default="NSL-KDD",
        help_text="Training dataset used by the model that produced this inference",
    )
    inference_time_ms = models.FloatField(null=True, blank=True)
    # Populated asynchronously by the SHAP explainer task
    shap_explanation = models.JSONField(
        null=True, blank=True,
        help_text="Top-N SHAP feature contributions: [{feature, value, shap_value, direction}]",
    )
    stage2 = models.JSONField(
        null=True, blank=True,
        help_text="Stage-2 hybrid cascade shadow/active routing outcome (rf_only, policy1, policy2)",
    )
    inferred_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "cs_ml_inference_logs"
        ordering = ["-inferred_at"]


class ComplianceReport(models.Model):
    """
    Governance and compliance report generated for a Tenant.
    Stores metrics snapshots and auditor findings.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="compliance_reports")
    title = models.CharField(max_length=255)
    report_type = models.CharField(max_length=50)  # ISO_27001, PCI_DSS, SOC_2, RBI_BANKING
    status = models.CharField(max_length=20, default="DRAFT")  # DRAFT, REVIEWED, APPROVED
    generated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    metrics = models.JSONField(default=dict, blank=True, help_text="Snapshot of metrics at generation time")
    findings = models.JSONField(default=list, blank=True, help_text="Compliance mapping items state")
    auditor_notes = models.TextField(blank=True)

    class Meta:
        db_table = "cs_compliance_reports"
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.report_type}] {self.title} — {self.status}"


class IPAllowlist(models.Model):
    """Per-tenant (or global) IP/CIDR allowlist entries that automated containment must never block."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(
        Tenant, on_delete=models.CASCADE, related_name="ip_allowlist", null=True, blank=True
    )
    ip_or_cidr = models.CharField(max_length=64, db_index=True)
    reason = models.CharField(max_length=500, blank=True)
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "tbl_ip_allowlist"
        ordering = ["-created_at"]
        unique_together = [["tenant", "ip_or_cidr"]]

    def __str__(self):
        scope = self.tenant.slug if self.tenant_id else "GLOBAL"
        return f"{scope}: {self.ip_or_cidr}"


class EnforcementAgent(models.Model):
    """On-prem Linux firewall enforcement agent authenticated via API key hash."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="enforcement_agents")
    name = models.CharField(max_length=120)
    api_key_hash = models.CharField(max_length=128, unique=True, db_index=True)
    last_seen = models.DateTimeField(null=True, blank=True, db_index=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "tbl_enforcement_agents"
        ordering = ["-created_at"]
        unique_together = [["tenant", "name"]]

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False

    @staticmethod
    def hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def __str__(self):
        return f"{self.tenant.slug}:{self.name} ({'active' if self.is_active else 'disabled'})"


class BlockCommand(models.Model):
    """Pull-queue IP block command dispatched to an on-prem EnforcementAgent."""

    class Status(models.TextChoices):
        QUEUED = "QUEUED", "Queued"
        APPLIED = "APPLIED", "Applied"
        FAILED = "FAILED", "Failed"
        EXPIRED = "EXPIRED", "Expired"
        REJECTED = "REJECTED", "Rejected"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="block_commands")
    agent = models.ForeignKey(
        EnforcementAgent, on_delete=models.SET_NULL, null=True, blank=True, related_name="commands"
    )
    alert = models.ForeignKey(
        Alert, on_delete=models.SET_NULL, null=True, blank=True, related_name="block_commands"
    )
    playbook_execution = models.ForeignKey(
        PlaybookExecution, on_delete=models.SET_NULL, null=True, blank=True, related_name="block_commands"
    )
    ip = models.GenericIPAddressField(db_index=True)
    reason = models.CharField(max_length=500, blank=True)
    expires_at = models.DateTimeField()
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.QUEUED, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    applied_at = models.DateTimeField(null=True, blank=True)
    result_message = models.TextField(blank=True)

    class Meta:
        db_table = "tbl_block_commands"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["tenant", "status", "expires_at"]),
        ]

    def __str__(self):
        return f"[{self.status}] {self.ip} (expires {self.expires_at})"


class IPEnrichmentCache(models.Model):
    """7-day cache for public-IP RDAP / GeoIP enrichment (never queried for private/reserved IPs)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    ip_address = models.GenericIPAddressField(unique=True, db_index=True)
    country = models.CharField(max_length=120, null=True, blank=True)
    city = models.CharField(max_length=120, null=True, blank=True)
    asn = models.BigIntegerField(null=True, blank=True)
    organization = models.CharField(max_length=255, null=True, blank=True)
    abuse_contact = models.CharField(max_length=255, null=True, blank=True)
    rdap_status = models.CharField(max_length=32, default="unavailable")
    fetched_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        db_table = "tbl_ip_enrichment_cache"
        ordering = ["-fetched_at"]

    def __str__(self):
        return f"{self.ip_address} ({self.rdap_status})"

