from django.conf import settings
from django.contrib.auth import authenticate
from rest_framework import serializers
from .models import (
    AuditLog,
    Company,
    CompanySetting,
    EmailActionToken,
    Permission,
    Role,
    RolePermission,
    Subscription,
    Team,
    User,
    UserPasskey,
    UserRole,
    WebhookEventLog,
    bootstrap_company_rbac,
    normalize_indian_mobile,
)


class CompanySerializer(serializers.ModelSerializer):
    class Meta:
        model = Company
        fields = [
            "id",
            "name",
            "legal_name",
            "rera_number",
            "gstin",
            "pan",
            "email",
            "phone",
            "address",
            "logo_url",
            "bank_name",
            "account_number",
            "ifsc_code",
            "is_active",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_phone(self, value):
        return normalize_indian_mobile(value) if value else ""


class CompanySignupSerializer(serializers.Serializer):
    company_name = serializers.CharField(max_length=255)
    legal_name = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")
    rera_number = serializers.CharField(max_length=100, required=False, allow_blank=True, default="")
    gstin = serializers.CharField(max_length=15, required=False, allow_blank=True, default="")
    admin_full_name = serializers.CharField(max_length=255)
    email = serializers.EmailField()
    phone = serializers.CharField(max_length=20, required=False, allow_blank=True, default="")
    password = serializers.CharField(write_only=True, min_length=8)

    def validate_phone(self, value):
        return normalize_indian_mobile(value) if value else ""

    def validate_email(self, value):
        normalized = value.strip().lower()
        if User.objects.filter(email__iexact=normalized).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return normalized

    def create(self, validated_data):
        phone = validated_data.get("phone", "")
        company = Company.objects.create(
            name=validated_data["company_name"],
            legal_name=validated_data.get("legal_name", ""),
            rera_number=validated_data.get("rera_number", ""),
            gstin=validated_data.get("gstin", ""),
            email=validated_data["email"],
            phone=phone,
        )
        admin_user = User.objects.create_user(
            email=validated_data["email"],
            password=validated_data["password"],
            full_name=validated_data["admin_full_name"],
            phone=phone,
            company=company,
            role=User.Role.ADMIN,
            is_staff=True,
        )
        bootstrap_company_rbac(company=company, admin_user=admin_user)
        return {"company": company, "user": admin_user}


class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)
    totp_code = serializers.CharField(required=False, allow_blank=True)

    def validate(self, attrs):
        email = attrs["email"].strip().lower()
        password = attrs["password"]
        user = authenticate(request=self.context.get("request"), email=email, password=password)
        if not user or not user.is_active:
            raise serializers.ValidationError("Invalid email or password.")
        attrs["user"] = user
        return attrs


class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField()


class MicrosoftSSOLoginSerializer(serializers.Serializer):
    id_token = serializers.CharField(required=False, allow_blank=True)
    access_token = serializers.CharField(required=False, allow_blank=True)
    email = serializers.EmailField(required=False)
    microsoft_oid = serializers.CharField(required=False)
    full_name = serializers.CharField(required=False, allow_blank=True)


class SetupLinkCompleteSerializer(serializers.Serializer):
    token = serializers.CharField()
    password = serializers.CharField(write_only=True, min_length=8)


class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()


class PasswordResetConfirmSerializer(serializers.Serializer):
    token = serializers.CharField()
    new_password = serializers.CharField(write_only=True, min_length=8)


class TeamSerializer(serializers.ModelSerializer):
    manager_name = serializers.CharField(source="manager.full_name", read_only=True)

    class Meta:
        model = Team
        fields = ["id", "company", "name", "manager", "manager_name", "is_active", "created_at", "updated_at"]
        read_only_fields = ["id", "company", "created_at", "updated_at"]


class TeamMemberManageSerializer(serializers.Serializer):
    user_id = serializers.IntegerField()
    team_id = serializers.IntegerField(allow_null=True, required=False)


class UserSerializer(serializers.ModelSerializer):
    team_name = serializers.CharField(source="team.name", read_only=True)
    password = serializers.CharField(write_only=True, required=False, min_length=8)
    setup_token = serializers.SerializerMethodField()
    setup_link = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = [
            "id",
            "company",
            "team",
            "team_name",
            "email",
            "full_name",
            "phone",
            "role",
            "password",
            "setup_token",
            "setup_link",
            "totp_enabled",
            "is_active",
            "is_staff",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "company", "setup_token", "setup_link", "totp_enabled", "created_at", "updated_at"]

    def validate_phone(self, value):
        return normalize_indian_mobile(value) if value else ""

    def get_setup_token(self, obj):
        return self.context.get("setup_token")

    def get_setup_link(self, obj):
        tok = self.context.get("setup_token")
        if not tok:
            return None
        base = getattr(settings, "FRONTEND_URL", "http://localhost:5173")
        return f"{base}/setup-account?token={tok}"

    def create(self, validated_data):
        password = validated_data.pop("password", None)
        return User.objects.create_user(password=password, **validated_data)

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)
        user = super().update(instance, validated_data)
        if password:
            user.set_password(password)
            user.save(update_fields=["password"])
        return user


class UserProfileSerializer(serializers.ModelSerializer):
    team_name = serializers.CharField(source="team.name", read_only=True)
    company_name = serializers.CharField(source="company.name", read_only=True)

    class Meta:
        model = User
        fields = [
            "id",
            "company",
            "company_name",
            "team",
            "team_name",
            "email",
            "full_name",
            "phone",
            "role",
            "totp_enabled",
            "is_active",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "company", "company_name", "email", "role", "totp_enabled", "is_active", "created_at", "updated_at"]

    def validate_phone(self, value):
        return normalize_indian_mobile(value) if value else ""


class PermissionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Permission
        fields = ["id", "module", "action", "description"]


class RolePermissionSerializer(serializers.ModelSerializer):
    module = serializers.CharField(source="permission.module", read_only=True)
    action = serializers.CharField(source="permission.action", read_only=True)

    class Meta:
        model = RolePermission
        fields = ["id", "role", "permission", "module", "action", "scope"]


class RoleSerializer(serializers.ModelSerializer):
    permissions = RolePermissionSerializer(source="role_permissions", many=True, read_only=True)

    class Meta:
        model = Role
        fields = ["id", "company", "code", "name", "is_system", "permissions", "created_at"]
        read_only_fields = ["id", "company", "created_at"]


class RolePermissionScopeUpdateSerializer(serializers.Serializer):
    permission_id = serializers.IntegerField()
    scope = serializers.ChoiceField(choices=RolePermission.Scope.choices)


class RolePermissionScopeResponseSerializer(serializers.Serializer):
    role_id = serializers.IntegerField()
    permission_id = serializers.IntegerField()
    module = serializers.CharField()
    action = serializers.CharField()
    scope = serializers.CharField()


class UserRoleSerializer(serializers.ModelSerializer):
    role_code = serializers.CharField(source="role.code", read_only=True)
    role_name = serializers.CharField(source="role.name", read_only=True)

    class Meta:
        model = UserRole
        fields = ["id", "user", "role", "role_code", "role_name", "company", "assigned_at"]
        read_only_fields = ["id", "company", "assigned_at"]


class CompanySettingSerializer(serializers.ModelSerializer):
    class Meta:
        model = CompanySetting
        fields = [
            "id",
            "company",
            "lead_sla_first_call_mins",
            "lead_sla_escalation_mins",
            "unit_block_hours",
            "partner_lock_default_days",
            "refund_tat_days",
            "refund_window_reminder_days",
            "send_refund_window_reminder",
            "builder_default_interest_rate_bps",
            "gst_land_abatement_pct",
            "gst_under_construction_res_pct",
            "gst_affordable_housing_pct",
            "gst_commercial_pct",
            "gst_ready_to_move_pct",
            "gst_cancellation_charge_pct",
            "md_daily_digest_enabled",
            "md_daily_digest_time",
            "updated_at",
        ]
        read_only_fields = ["id", "company", "updated_at"]


class SubscriptionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Subscription
        fields = [
            "id",
            "company",
            "plan_name",
            "status",
            "max_users",
            "max_projects",
            "amount_paise",
            "starts_at",
            "expires_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "company", "created_at", "updated_at"]


class AuditLogSerializer(serializers.ModelSerializer):
    actor_email = serializers.EmailField(source="actor.email", read_only=True)
    actor_name = serializers.CharField(source="actor.full_name", read_only=True)

    class Meta:
        model = AuditLog
        fields = [
            "id",
            "company",
            "actor",
            "actor_email",
            "actor_name",
            "module",
            "action",
            "entity_type",
            "entity_id",
            "before_state",
            "after_state",
            "ip_address",
            "created_at",
        ]
        read_only_fields = fields


class UserPasskeySerializer(serializers.ModelSerializer):
    class Meta:
        model = UserPasskey
        fields = ["id", "company", "user", "credential_id", "device_name", "sign_count", "created_at", "last_used_at"]
        read_only_fields = ["id", "company", "user", "sign_count", "created_at", "last_used_at"]


class EmailActionTokenSerializer(serializers.ModelSerializer):
    class Meta:
        model = EmailActionToken
        fields = ["id", "company", "user", "purpose", "expires_at", "is_used", "created_at"]
        read_only_fields = fields


class WebhookEventLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = WebhookEventLog
        fields = [
            "id",
            "company",
            "source",
            "external_lead_id",
            "lead_name",
            "phone",
            "email",
            "project_code",
            "budget_min_paise",
            "budget_max_paise",
            "notes",
            "processed_status",
            "created_at",
        ]
        read_only_fields = ["id", "company", "processed_status", "created_at"]

    def validate_phone(self, value):
        return normalize_indian_mobile(value)
