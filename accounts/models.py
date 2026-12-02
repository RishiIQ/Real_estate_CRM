import re
import secrets
from datetime import timedelta
from django.conf import settings
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone


def normalize_indian_mobile(value: str) -> str:
    if not value:
        return ""
    digits = re.sub(r"\D", "", value)
    if len(digits) == 10:
        return f"+91{digits}"
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    if value.startswith("+") and 10 <= len(digits) <= 15:
        return f"+{digits}"
    raise ValidationError("Mobile number must be a valid 10-digit Indian number (+91XXXXXXXXXX).")


class Company(models.Model):
    name = models.CharField(max_length=255)
    legal_name = models.CharField(max_length=255, blank=True, default="")
    rera_number = models.CharField(max_length=100, blank=True, default="")
    gstin = models.CharField(max_length=15, blank=True, default="")
    pan = models.CharField(max_length=10, blank=True, default="")
    email = models.EmailField(blank=True, default="")
    phone = models.CharField(max_length=20, blank=True, default="")
    address = models.TextField(blank=True, default="")
    logo_url = models.URLField(max_length=500, blank=True, default="")
    bank_name = models.CharField(max_length=150, blank=True, default="")
    account_number = models.CharField(max_length=64, blank=True, default="")
    ifsc_code = models.CharField(max_length=20, blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "companies"
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if self.phone:
            self.phone = normalize_indian_mobile(self.phone)
        super().save(*args, **kwargs)


class Team(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="teams")
    name = models.CharField(max_length=120)
    manager = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="managed_teams",
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "teams"
        unique_together = [("company", "name")]
        ordering = ["name"]


class UserManager(BaseUserManager):
    def create_user(self, email: str, password: str | None = None, **extra_fields):
        if not email:
            raise ValueError("Email address is required.")
        normalized_email = self.normalize_email(email)
        if extra_fields.get("phone"):
            extra_fields["phone"] = normalize_indian_mobile(extra_fields["phone"])
        user = self.model(email=normalized_email, **extra_fields)
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save(using=self._db)
        return user

    def create_superuser(self, email: str, password: str | None = None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("is_active", True)
        extra_fields.setdefault("role", User.Role.ADMIN)
        return self.create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    class Role(models.TextChoices):
        SUPER_ADMIN = "super_admin", "Super Admin"
        ADMIN = "admin", "Admin (MD/Owner)"
        SALES_MANAGER = "sales_manager", "Sales Manager"
        SALES_EXECUTIVE = "sales_executive", "Sales Executive"
        SITE_EXECUTIVE = "site_executive", "Site Executive"
        ACCOUNTS = "accounts", "Accounts"
        CHANNEL_PARTNER = "channel_partner", "Channel Partner"

    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="users", null=True, blank=True)
    team = models.ForeignKey(Team, on_delete=models.SET_NULL, related_name="members", null=True, blank=True)
    email = models.EmailField(unique=True)
    full_name = models.CharField(max_length=255)
    phone = models.CharField(max_length=20, blank=True, default="")
    role = models.CharField(max_length=32, choices=Role.choices, default=Role.SALES_EXECUTIVE)
    microsoft_oid = models.CharField(max_length=128, null=True, blank=True, unique=True)
    totp_secret = models.CharField(max_length=64, blank=True, default="")
    totp_enabled = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["full_name"]

    class Meta:
        db_table = "users"
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if self.phone:
            self.phone = normalize_indian_mobile(self.phone)
        super().save(*args, **kwargs)

    def has_crm_permission(self, module: str, action: str) -> str | None:
        if self.is_superuser or self.role == self.Role.SUPER_ADMIN:
            return RolePermission.Scope.ALL
        if not self.company_id:
            return None
        scope_rank = {RolePermission.Scope.ALL: 3, RolePermission.Scope.TEAM: 2, RolePermission.Scope.OWN: 1}
        best_scope = None
        role_ids = list(UserRole.objects.filter(user=self, company_id=self.company_id).values_list("role_id", flat=True))
        if not role_ids and self.role:
            role_ids = list(Role.objects.filter(company_id=self.company_id, code=self.role).values_list("id", flat=True))
        if role_ids:
            scopes = RolePermission.objects.filter(
                role_id__in=role_ids, permission__module=module, permission__action=action
            ).values_list("scope", flat=True)
            for sc in scopes:
                if best_scope is None or scope_rank.get(sc, 0) > scope_rank.get(best_scope, 0):
                    best_scope = sc
        return best_scope


class Role(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="roles")
    code = models.CharField(max_length=32)
    name = models.CharField(max_length=100)
    is_system = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "roles"
        unique_together = [("company", "code")]
        ordering = ["id"]


class Permission(models.Model):
    class Action(models.TextChoices):
        CREATE = "create", "Create"
        READ = "read", "Read"
        UPDATE = "update", "Update"
        DELETE = "delete", "Delete"
        APPROVE = "approve", "Approve"
        EXPORT = "export", "Export"

    module = models.CharField(max_length=64)
    action = models.CharField(max_length=16, choices=Action.choices)
    description = models.CharField(max_length=255, blank=True, default="")

    class Meta:
        db_table = "permissions"
        unique_together = [("module", "action")]


class RolePermission(models.Model):
    class Scope(models.TextChoices):
        ALL = "all", "All Records"
        TEAM = "team", "Team Records"
        OWN = "own", "Own Records"

    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="role_permissions")
    permission = models.ForeignKey(Permission, on_delete=models.CASCADE, related_name="role_permissions")
    scope = models.CharField(max_length=16, choices=Scope.choices, default=Scope.OWN)

    class Meta:
        db_table = "role_permissions"
        unique_together = [("role", "permission")]


class UserRole(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="user_roles")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="user_roles")
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="user_roles")
    assigned_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "user_roles"
        unique_together = [("user", "role", "company")]


class CompanySetting(models.Model):
    company = models.OneToOneField(Company, on_delete=models.CASCADE, related_name="settings")
    lead_sla_first_call_mins = models.PositiveIntegerField(default=15)
    lead_sla_escalation_mins = models.PositiveIntegerField(default=60)
    unit_block_hours = models.PositiveIntegerField(default=48)
    partner_lock_default_days = models.PositiveIntegerField(default=60)
    refund_tat_days = models.PositiveIntegerField(default=45)
    refund_window_reminder_days = models.PositiveIntegerField(default=2)
    send_refund_window_reminder = models.BooleanField(default=True)
    builder_default_interest_rate_bps = models.PositiveIntegerField(default=900)
    gst_land_abatement_pct = models.DecimalField(max_digits=5, decimal_places=2, default="33.33")
    gst_under_construction_res_pct = models.DecimalField(max_digits=5, decimal_places=2, default="5.00")
    gst_affordable_housing_pct = models.DecimalField(max_digits=5, decimal_places=2, default="1.00")
    gst_commercial_pct = models.DecimalField(max_digits=5, decimal_places=2, default="12.00")
    gst_ready_to_move_pct = models.DecimalField(max_digits=5, decimal_places=2, default="0.00")
    gst_cancellation_charge_pct = models.DecimalField(max_digits=5, decimal_places=2, default="18.00")
    md_daily_digest_enabled = models.BooleanField(default=True)
    md_daily_digest_time = models.TimeField(default="09:00:00")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "settings"


class ProjectPolicy(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="project_policies")
    project_name = models.CharField(max_length=150)
    gst_under_construction_res_pct = models.DecimalField(max_digits=5, decimal_places=2, default="5.00")
    gst_affordable_housing_pct = models.DecimalField(max_digits=5, decimal_places=2, default="1.00")
    gst_commercial_pct = models.DecimalField(max_digits=5, decimal_places=2, default="12.00")
    gst_ready_to_move_pct = models.DecimalField(max_digits=5, decimal_places=2, default="0.00")
    refund_slab_0_15_pct = models.DecimalField(max_digits=5, decimal_places=2, default="0.00")
    refund_slab_16_30_pct = models.DecimalField(max_digits=5, decimal_places=2, default="1.00")
    refund_slab_31_60_pct = models.DecimalField(max_digits=5, decimal_places=2, default="1.50")
    refund_tat_days = models.PositiveIntegerField(default=45)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "project_policies"
        unique_together = [("company", "project_name")]
        ordering = ["project_name"]


class Subscription(models.Model):
    class Status(models.TextChoices):
        TRIAL = "trial", "Trial"
        ACTIVE = "active", "Active"
        PAST_DUE = "past_due", "Past Due"
        CANCELLED = "cancelled", "Cancelled"

    company = models.OneToOneField(Company, on_delete=models.CASCADE, related_name="subscription")
    plan_name = models.CharField(max_length=64, default="enterprise")
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.ACTIVE)
    max_users = models.PositiveIntegerField(default=50)
    max_projects = models.PositiveIntegerField(default=20)
    amount_paise = models.BigIntegerField(default=0)
    starts_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "subscriptions"


class AuditLog(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="audit_logs")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="audit_logs")
    module = models.CharField(max_length=64)
    action = models.CharField(max_length=64)
    entity_type = models.CharField(max_length=64)
    entity_id = models.CharField(max_length=64)
    before_state = models.JSONField(default=dict, blank=True)
    after_state = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "audit_logs"
        ordering = ["-created_at"]


class UserPasskey(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="passkeys")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="passkeys")
    credential_id = models.CharField(max_length=512, unique=True)
    public_key = models.TextField()
    sign_count = models.PositiveIntegerField(default=0)
    device_name = models.CharField(max_length=120, default="Device Passkey")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "passkeys"


class EmailActionToken(models.Model):
    class Purpose(models.TextChoices):
        SETUP_LINK = "setup_link", "Account Setup Link (24h)"
        PASSWORD_RESET = "password_reset", "Password Reset Link (30m)"

    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="email_tokens", null=True, blank=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="email_tokens")
    purpose = models.CharField(max_length=24, choices=Purpose.choices)
    token = models.CharField(max_length=96, unique=True)
    expires_at = models.DateTimeField()
    is_used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "email_action_tokens"

    @classmethod
    def create_setup_link_token(cls, user: User) -> "EmailActionToken":
        cls.objects.filter(user=user, purpose=cls.Purpose.SETUP_LINK, is_used=False).update(is_used=True)
        return cls.objects.create(
            company=user.company,
            user=user,
            purpose=cls.Purpose.SETUP_LINK,
            token=secrets.token_urlsafe(36),
            expires_at=timezone.now() + timedelta(hours=24),
        )

    @classmethod
    def create_password_reset_token(cls, user: User) -> "EmailActionToken":
        cls.objects.filter(user=user, purpose=cls.Purpose.PASSWORD_RESET, is_used=False).update(is_used=True)
        return cls.objects.create(
            company=user.company,
            user=user,
            purpose=cls.Purpose.PASSWORD_RESET,
            token=secrets.token_urlsafe(36),
            expires_at=timezone.now() + timedelta(minutes=30),
        )


class WebhookEventLog(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="webhook_events", null=True, blank=True)
    source = models.CharField(max_length=64)
    external_lead_id = models.CharField(max_length=128)
    lead_name = models.CharField(max_length=255)
    phone = models.CharField(max_length=20)
    email = models.EmailField(blank=True, default="")
    project_code = models.CharField(max_length=64, blank=True, default="")
    budget_min_paise = models.BigIntegerField(null=True, blank=True)
    budget_max_paise = models.BigIntegerField(null=True, blank=True)
    notes = models.TextField(blank=True, default="")
    raw_payload = models.JSONField(default=dict)
    processed_status = models.CharField(max_length=32, default="received")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "webhook_event_logs"
        unique_together = [("company", "source", "external_lead_id")]
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if self.phone:
            self.phone = normalize_indian_mobile(self.phone)
        super().save(*args, **kwargs)


class Lead(models.Model):
    class Temperature(models.TextChoices):
        HOT = "hot", "Hot"
        WARM = "warm", "Warm"
        COLD = "cold", "Cold"

    class Stage(models.TextChoices):
        NEW = "new", "New"
        CONTACTED = "contacted", "Contacted"
        VISIT_SCHEDULED = "visit_scheduled", "Visit scheduled"
        NEGOTIATION = "negotiation", "Negotiation"
        BOOKED = "booked", "Booked"
        NURTURE = "nurture", "Nurture"
        LOST = "lost", "Lost"

    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="leads")
    team = models.ForeignKey(Team, on_delete=models.SET_NULL, null=True, blank=True, related_name="leads")
    assigned_to = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="assigned_leads")
    code = models.CharField(max_length=32)
    full_name = models.CharField(max_length=255)
    phone = models.CharField(max_length=20)
    email = models.EmailField(blank=True, default="")
    source = models.CharField(max_length=64, default="website")
    project_name = models.CharField(max_length=150, default="")
    budget_min_paise = models.BigIntegerField(null=True, blank=True)
    budget_max_paise = models.BigIntegerField(null=True, blank=True)
    temperature = models.CharField(max_length=16, choices=Temperature.choices, default=Temperature.WARM)
    stage = models.CharField(max_length=32, choices=Stage.choices, default=Stage.NEW)
    disposition_reason = models.CharField(max_length=255, blank=True, default="")
    recontact_date = models.DateField(null=True, blank=True)
    partner_id = models.IntegerField(null=True, blank=True)
    lock_expires_at = models.DateTimeField(null=True, blank=True)
    first_call_logged_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "leads"
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if self.phone:
            self.phone = normalize_indian_mobile(self.phone)
        super().save(*args, **kwargs)


class Unit(models.Model):
    class Status(models.TextChoices):
        AVAILABLE = "available", "Available"
        BLOCKED = "blocked", "Blocked"
        BOOKED = "booked", "Booked"
        SOLD = "sold", "Sold"

    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="units")
    project_name = models.CharField(max_length=150)
    tower_name = models.CharField(max_length=64, default="Tower A")
    floor_label = models.CharField(max_length=64, default="Floor 1")
    unit_code = models.CharField(max_length=32)
    area_sqft = models.PositiveIntegerField(default=1000)
    total_cost_paise = models.BigIntegerField(default=0)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.AVAILABLE)
    blocked_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="blocked_units")
    block_expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "units"
        unique_together = [("company", "project_name", "unit_code")]
        ordering = ["unit_code"]


class Booking(models.Model):
    class Status(models.TextChoices):
        PENDING_APPROVAL = "pending_approval", "Pending approval"
        BOOKED = "booked", "Booked"
        CANCELLATION_REQUESTED = "cancellation_requested", "Cancellation requested"
        CANCELLED = "cancelled", "Cancelled"
        REJECTED = "rejected", "Rejected"
        HANDED_OVER = "handed_over", "Handed over"

    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="bookings")
    unit = models.ForeignKey(Unit, on_delete=models.PROTECT, related_name="bookings")
    lead = models.ForeignKey(Lead, on_delete=models.SET_NULL, null=True, blank=True, related_name="bookings")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="created_bookings")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="approved_bookings")
    partner_id = models.IntegerField(null=True, blank=True)
    buyer_name = models.CharField(max_length=255)
    buyer_phone = models.CharField(max_length=20, blank=True, default="")
    buyer_gstin = models.CharField(max_length=15, blank=True, default="")
    agreement_value_paise = models.BigIntegerField(default=0)
    amount_paid_paise = models.BigIntegerField(default=0)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING_APPROVAL)
    approved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "bookings"
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if self.buyer_phone:
            self.buyer_phone = normalize_indian_mobile(self.buyer_phone)
        super().save(*args, **kwargs)


class PaymentRecord(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="payments")
    booking = models.ForeignKey(Booking, on_delete=models.CASCADE, related_name="payments")
    milestone_name = models.CharField(max_length=150)
    amount_paise = models.BigIntegerField()
    payment_date = models.DateField(default=timezone.now)
    payment_mode = models.CharField(max_length=32, default="NEFT / RTGS")
    utr_reference = models.CharField(max_length=120)
    receipt_pdf_url = models.URLField(max_length=500, blank=True, default="")
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="recorded_payments")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "payments"
        ordering = ["-created_at"]


class CancellationRefund(models.Model):
    class Status(models.TextChoices):
        REQUESTED = "cancellation_requested", "Cancellation requested"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"
        REFUND_PENDING = "refund_pending", "Refund pending"
        REFUND_PAID = "refund_paid", "Refund paid"
        REFUND_OVERDUE = "refund_overdue", "Refund overdue"
        CANCELLED = "cancelled", "Cancelled"

    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="cancellations")
    booking = models.ForeignKey(Booking, on_delete=models.CASCADE, related_name="cancellations")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="requested_cancellations")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="approved_cancellations")
    days_since_booking = models.PositiveIntegerField(default=0)
    unit_cost_paise = models.BigIntegerField(default=0)
    amount_paid_paise = models.BigIntegerField(default=0)
    deduction_pct = models.DecimalField(max_digits=5, decimal_places=2, default="0.00")
    deduction_paise = models.BigIntegerField(default=0)
    gst_on_deduction_paise = models.BigIntegerField(default=0)
    net_refund_paise = models.BigIntegerField(default=0)
    reason = models.CharField(max_length=255, default="Buyer request")
    refund_due_date = models.DateField(null=True, blank=True)
    commission_reversed = models.BooleanField(default=False)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.REQUESTED)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "cancellations_refunds"
        ordering = ["-created_at"]


class BookingDocument(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE, related_name="booking_documents")
    booking = models.ForeignKey(Booking, on_delete=models.CASCADE, related_name="documents")
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="uploaded_documents")
    file_name = models.CharField(max_length=255)
    file_url = models.URLField(max_length=500)
    mime_type = models.CharField(max_length=64, default="application/pdf")
    size_bytes = models.PositiveBigIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "booking_documents"
        ordering = ["-created_at"]


DEFAULT_ROLE_MATRIX = {
    "admin": {
        "leads": ("all", ["create", "read", "update", "delete", "export"]),
        "site_visits": ("all", ["create", "read", "update", "delete", "export"]),
        "projects": ("all", ["create", "read", "update", "delete", "export"]),
        "unit_blocks": ("all", ["create", "read", "update", "delete", "approve"]),
        "bookings": ("all", ["create", "read", "update", "delete", "approve", "export"]),
        "refunds": ("all", ["create", "read", "update", "delete", "approve", "export"]),
        "payments": ("all", ["create", "read", "update", "delete", "export"]),
        "gst": ("all", ["create", "read", "update", "delete", "export"]),
        "partners": ("all", ["create", "read", "update", "delete", "approve", "export"]),
        "commissions": ("all", ["create", "read", "update", "delete", "approve", "export"]),
        "reports": ("all", ["read", "export"]),
        "users": ("all", ["create", "read", "update", "delete"]),
    },
    "sales_manager": {
        "leads": ("all", ["create", "read", "update", "delete", "export"]),
        "site_visits": ("all", ["create", "read", "update", "delete", "export"]),
        "projects": ("all", ["read", "update", "approve"]),
        "unit_blocks": ("all", ["create", "read", "update", "approve"]),
        "bookings": ("all", ["create", "read", "update", "approve", "export"]),
        "refunds": ("all", ["create", "read", "update", "approve"]),
        "payments": ("all", ["read"]),
        "gst": ("all", ["read"]),
        "partners": ("all", ["create", "read", "update", "approve"]),
        "commissions": ("all", ["read", "approve"]),
        "reports": ("all", ["read", "export"]),
        "users": ("all", ["read"]),
    },
    "sales_executive": {
        "leads": ("own", ["create", "read", "update"]),
        "site_visits": ("own", ["create", "read", "update"]),
        "projects": ("all", ["read"]),
        "unit_blocks": ("own", ["create", "read"]),
        "bookings": ("own", ["create", "read"]),
        "refunds": ("own", ["create", "read"]),
        "payments": ("own", ["read"]),
        "partners": ("all", ["read"]),
        "reports": ("own", ["read"]),
    },
    "site_executive": {
        "leads": ("own", ["create", "read"]),
        "site_visits": ("all", ["read", "update"]),
        "projects": ("all", ["read"]),
    },
    "accounts": {
        "leads": ("all", ["read"]),
        "site_visits": ("all", ["read"]),
        "projects": ("all", ["read"]),
        "unit_blocks": ("all", ["read"]),
        "bookings": ("all", ["read", "update"]),
        "refunds": ("all", ["create", "read", "update"]),
        "payments": ("all", ["create", "read", "update", "delete", "export"]),
        "gst": ("all", ["read", "update", "export"]),
        "partners": ("all", ["read"]),
        "commissions": ("all", ["create", "read", "update"]),
        "reports": ("all", ["read", "export"]),
    },
    "channel_partner": {
        "leads": ("own", ["create", "read"]),
        "site_visits": ("own", ["create", "read"]),
        "projects": ("all", ["read"]),
        "unit_blocks": ("own", ["create", "read"]),
        "bookings": ("own", ["read"]),
        "refunds": ("own", ["read"]),
        "partners": ("own", ["read"]),
        "commissions": ("own", ["read"]),
        "reports": ("own", ["read"]),
    },
}


def bootstrap_company_rbac(company: Company, admin_user: User | None = None) -> None:
    CompanySetting.objects.get_or_create(company=company)
    Subscription.objects.get_or_create(company=company)
    role_labels = dict(User.Role.choices)
    for role_code, modules_map in DEFAULT_ROLE_MATRIX.items():
        role_obj, _ = Role.objects.get_or_create(
            company=company,
            code=role_code,
            defaults={"name": role_labels.get(role_code, role_code), "is_system": True},
        )
        for mod_name, (scope, actions) in modules_map.items():
            for act in actions:
                perm_obj, _ = Permission.objects.get_or_create(
                    module=mod_name,
                    action=act,
                    defaults={"description": f"{mod_name}.{act}"},
                )
                RolePermission.objects.get_or_create(
                    role=role_obj,
                    permission=perm_obj,
                    defaults={"scope": scope},
                )
        if admin_user and role_code == User.Role.ADMIN:
            UserRole.objects.get_or_create(user=admin_user, role=role_obj, company=company)