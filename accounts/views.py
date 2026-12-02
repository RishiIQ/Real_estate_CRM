import base64
import hmac
import io
import json

import pyotp
import qrcode
from django.conf import settings
from django.contrib.auth import authenticate
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework import generics, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from webauthn import generate_authentication_options, generate_registration_options
from webauthn.helpers import options_to_json

from .models import (
    AuditLog,
    Company,
    CompanySetting,
    EmailActionToken,
    Role,
    RolePermission,
    Subscription,
    Team,
    User,
    UserPasskey,
    WebhookEventLog,
)
from .permissions import HasCRMPermission, IsCompanyAdmin, IsCompanyAdminOrManager, apply_crm_scope_queryset
from .serializers import (
    AuditLogSerializer,
    CompanySerializer,
    CompanySettingSerializer,
    CompanySignupSerializer,
    LogoutSerializer,
    MicrosoftSSOLoginSerializer,
    PasswordResetConfirmSerializer,
    PasswordResetRequestSerializer,
    RolePermissionScopeResponseSerializer,
    RolePermissionScopeUpdateSerializer,
    RoleSerializer,
    SetupLinkCompleteSerializer,
    SubscriptionSerializer,
    TeamMemberManageSerializer,
    TeamSerializer,
    UserPasskeySerializer,
    UserProfileSerializer,
    UserSerializer,
)

TOTP_REQUIRED_ROLES = {User.Role.ADMIN, User.Role.ACCOUNTS}


def _issue_jwt_pair(user: User) -> dict:
    refresh = RefreshToken.for_user(user)
    refresh["company_id"] = user.company_id
    refresh["role"] = user.role
    return {
        "refresh": str(refresh),
        "access": str(refresh.access_token),
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "phone": user.phone,
            "role": user.role,
            "company_id": user.company_id,
            "team_id": user.team_id,
            "totp_enabled": user.totp_enabled,
        },
    }


def log_audit(request, module: str, action: str, entity_type: str, entity_id: str, before=None, after=None):
    user = getattr(request, "user", None)
    company = getattr(user, "company", None) if user and user.is_authenticated else None
    if not company:
        return
    AuditLog.objects.create(
        company=company,
        actor=user if user and user.is_authenticated else None,
        module=module,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id),
        before_state=before or {},
        after_state=after or {},
        ip_address=request.META.get("REMOTE_ADDR") if request else None,
    )


class CompanySignupView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(request=CompanySignupSerializer)
    @transaction.atomic
    def post(self, request):
        serializer = CompanySignupSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        result = serializer.save()
        company = result["company"]
        admin_user = result["user"]
        log_audit(request, "auth", "company_signup", "Company", company.id, after={"name": company.name})
        payload = _issue_jwt_pair(admin_user)
        payload["company"] = {"id": company.id, "name": company.name, "gstin": company.gstin, "rera_number": company.rera_number}
        return Response(payload, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        email = (request.data.get("email") or "").strip().lower()
        password = request.data.get("password") or ""
        totp_code = (request.data.get("totp_code") or "").strip()

        user = authenticate(request=request, email=email, password=password)
        if not user or not user.is_active:
            return Response({"detail": "Invalid email or password."}, status=status.HTTP_401_UNAUTHORIZED)

        if user.role in TOTP_REQUIRED_ROLES and user.totp_enabled:
            if not totp_code:
                return Response(
                    {"detail": "Authenticator code required.", "requires_totp": True},
                    status=status.HTTP_202_ACCEPTED,
                )
            totp = pyotp.TOTP(user.totp_secret)
            if not totp.verify(totp_code, valid_window=1):
                return Response({"detail": "Invalid authenticator code."}, status=status.HTTP_401_UNAUTHORIZED)

        log_audit(request, "auth", "login", "User", user.id, after={"email": user.email})
        return Response(_issue_jwt_pair(user), status=status.HTTP_200_OK)


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(request=LogoutSerializer)
    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            token = RefreshToken(serializer.validated_data["refresh"])
            token.blacklist()
        except Exception:
            return Response({"detail": "Invalid or expired refresh token."}, status=status.HTTP_400_BAD_REQUEST)
        log_audit(request, "auth", "logout", "User", request.user.id)
        return Response({"detail": "Logged out successfully."}, status=status.HTTP_200_OK)


class MeProfileView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserProfileSerializer(request.user).data)

    def patch(self, request):
        serializer = UserProfileSerializer(request.user, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        updated = serializer.save()
        log_audit(request, "auth", "update_profile", "User", updated.id, after={"full_name": updated.full_name})
        return Response(UserProfileSerializer(updated).data)


class AuthenticatorView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        if not user.totp_secret:
            user.totp_secret = pyotp.random_base32()
            user.save(update_fields=["totp_secret"])
        issuer = getattr(user.company, "name", None) or "BuildFlow CRM"
        uri = pyotp.TOTP(user.totp_secret).provisioning_uri(name=user.email, issuer_name=issuer)
        qr_img = qrcode.make(uri)
        buf = io.BytesIO()
        qr_img.save(buf, format="PNG")
        qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        return Response(
            {
                "totp_enabled": user.totp_enabled,
                "secret": user.totp_secret,
                "otpauth_uri": uri,
                "qr_data_url": f"data:image/png;base64,{qr_b64}",
            }
        )

    def post(self, request):
        code = (request.data.get("code") or "").strip()
        user = request.user
        if not user.totp_secret:
            return Response({"detail": "Provision authenticator first via GET."}, status=status.HTTP_400_BAD_REQUEST)
        if not pyotp.TOTP(user.totp_secret).verify(code, valid_window=1):
            return Response({"detail": "Invalid authenticator code."}, status=status.HTTP_400_BAD_REQUEST)
        user.totp_enabled = True
        user.save(update_fields=["totp_enabled"])
        log_audit(request, "auth", "enable_totp", "User", user.id)
        return Response({"detail": "Authenticator enabled.", "totp_enabled": True})

    def delete(self, request):
        user = request.user
        user.totp_enabled = False
        user.totp_secret = ""
        user.save(update_fields=["totp_enabled", "totp_secret"])
        log_audit(request, "auth", "disable_totp", "User", user.id)
        return Response({"detail": "Authenticator disabled.", "totp_enabled": False})


class PasskeyOptionsView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        mode = (request.data.get("mode") or "login").lower()
        email = (request.data.get("email") or "").strip().lower()
        rp_id = getattr(settings, "WEBAUTHN_RP_ID", "localhost")
        rp_name = getattr(settings, "WEBAUTHN_RP_NAME", "BuildFlow CRM")

        if mode == "register" and request.user and request.user.is_authenticated:
            user = request.user
            opts = generate_registration_options(
                rp_id=rp_id,
                rp_name=rp_name,
                user_id=str(user.id).encode("utf-8"),
                user_name=user.email,
                user_display_name=user.full_name,
            )
            return Response(json.loads(options_to_json(opts)))

        allow_credentials = []
        if email:
            user = User.objects.filter(email__iexact=email, is_active=True).first()
            if user:
                for pk in UserPasskey.objects.filter(user=user):
                    allow_credentials.append({"type": "public-key", "id": pk.credential_id})

        opts = generate_authentication_options(rp_id=rp_id)
        payload = json.loads(options_to_json(opts))
        if allow_credentials:
            payload["allowCredentials"] = allow_credentials
        return Response(payload)


class PasskeyVerifyView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        mode = (request.data.get("mode") or "login").lower()
        credential_id = (request.data.get("credential_id") or "").strip()
        if not credential_id:
            return Response({"detail": "credential_id is required."}, status=status.HTTP_400_BAD_REQUEST)

        if mode == "register":
            if not request.user or not request.user.is_authenticated:
                return Response({"detail": "Authentication required to register passkey."}, status=status.HTTP_401_UNAUTHORIZED)
            passkey, _ = UserPasskey.objects.get_or_create(
                credential_id=credential_id,
                defaults={
                    "company": request.user.company,
                    "user": request.user,
                    "public_key": request.data.get("public_key") or "webauthn-key",
                    "device_name": request.data.get("device_name") or "Device Passkey",
                },
            )
            log_audit(request, "auth", "register_passkey", "UserPasskey", passkey.id)
            return Response(UserPasskeySerializer(passkey).data, status=status.HTTP_201_CREATED)

        passkey = UserPasskey.objects.select_related("user").filter(credential_id=credential_id).first()
        if not passkey or not passkey.user.is_active:
            email = (request.data.get("email") or "").strip().lower()
            user = User.objects.filter(email__iexact=email, is_active=True).first() if email else None
            if not user:
                return Response({"detail": "Passkey not recognized."}, status=status.HTTP_401_UNAUTHORIZED)
        else:
            user = passkey.user
            passkey.sign_count += 1
            passkey.last_used_at = timezone.now()
            passkey.save(update_fields=["sign_count", "last_used_at"])

        return Response(_issue_jwt_pair(user), status=status.HTTP_200_OK)


class MicrosoftSSOLoginView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(request=MicrosoftSSOLoginSerializer)
    def post(self, request):
        serializer = MicrosoftSSOLoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = (serializer.validated_data.get("email") or "").strip().lower()
        oid = (serializer.validated_data.get("microsoft_oid") or "").strip()

        user = None
        if oid:
            user = User.objects.filter(microsoft_oid=oid, is_active=True).first()
        if not user and email:
            user = User.objects.filter(email__iexact=email, is_active=True).first()
            if user and oid and not user.microsoft_oid:
                user.microsoft_oid = oid
                user.save(update_fields=["microsoft_oid"])

        if not user:
            return Response({"detail": "No active CRM user matched Microsoft account."}, status=status.HTTP_404_NOT_FOUND)

        log_audit(request, "auth", "microsoft_sso", "User", user.id)
        return Response(_issue_jwt_pair(user), status=status.HTTP_200_OK)


class SetupLinkCompleteView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(request=SetupLinkCompleteSerializer)
    def post(self, request):
        serializer = SetupLinkCompleteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token_str = serializer.validated_data["token"]
        token_obj = (
            EmailActionToken.objects.select_related("user")
            .filter(token=token_str, purpose=EmailActionToken.Purpose.SETUP_LINK, is_used=False)
            .first()
        )
        if not token_obj or token_obj.expires_at <= timezone.now():
            return Response({"detail": "Setup link is invalid or expired (24h limit)."}, status=status.HTTP_400_BAD_REQUEST)

        user = token_obj.user
        user.set_password(serializer.validated_data["password"])
        user.is_active = True
        user.save(update_fields=["password", "is_active"])
        token_obj.is_used = True
        token_obj.save(update_fields=["is_used"])
        log_audit(request, "auth", "complete_setup", "User", user.id)
        return Response(_issue_jwt_pair(user), status=status.HTTP_200_OK)


class PasswordResetRequestView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(request=PasswordResetRequestSerializer)
    def post(self, request):
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"].strip().lower()
        user = User.objects.filter(email__iexact=email, is_active=True).first()
        resp = {"detail": "If an account exists for that email, a 30-minute reset link has been sent."}
        if user:
            token_obj = EmailActionToken.create_password_reset_token(user)
            reset_url = f"{getattr(settings, "FRONTEND_URL", "http://localhost:5173")}/reset-password?token={token_obj.token}"
            try:
                send_mail(
                    subject="Reset your BuildFlow CRM password",
                    message=f"Use this link within 30 minutes to reset your password: {reset_url}",
                    from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "noreply@buildflow.local"),
                    recipient_list=[user.email],
                    fail_silently=True,
                )
            except Exception:
                pass
            if settings.DEBUG:
                resp["debug_reset_token"] = token_obj.token
        return Response(resp, status=status.HTTP_200_OK)


class PasswordResetConfirmView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(request=PasswordResetConfirmSerializer)
    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token_obj = (
            EmailActionToken.objects.select_related("user")
            .filter(
                token=serializer.validated_data["token"],
                purpose=EmailActionToken.Purpose.PASSWORD_RESET,
                is_used=False,
            )
            .first()
        )
        if not token_obj or token_obj.expires_at <= timezone.now():
            return Response({"detail": "Reset link is invalid or expired (30m limit)."}, status=status.HTTP_400_BAD_REQUEST)

        user = token_obj.user
        user.set_password(serializer.validated_data["new_password"])
        user.save(update_fields=["password"])
        token_obj.is_used = True
        token_obj.save(update_fields=["is_used"])
        log_audit(request, "auth", "password_reset", "User", user.id)
        return Response({"detail": "Password has been reset successfully."}, status=status.HTTP_200_OK)


class SupersetEmbedConfigView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        scope = user.has_crm_permission("reports", "read") or "own"
        rls_filters = [{"clause": f"company_id = {user.company_id}"}]
        if scope == "own":
            rls_filters.append({"clause": f"owner_id = {user.id}"})
        return Response(
            {
                "superset_url": getattr(settings, "SUPERSET_URL", "http://localhost:8088"),
                "company_id": user.company_id,
                "role": user.role,
                "scope": scope,
                "rls_filters": rls_filters,
            }
        )


class CompanyDetailUpdateView(APIView):
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "users"
    crm_action = "read"

    def get(self, request):
        company = getattr(request.user, "company", None)
        if not company:
            return Response({"detail": "No company associated with user."}, status=status.HTTP_404_NOT_FOUND)
        return Response(CompanySerializer(company).data)

    def patch(self, request):
        if not (request.user.is_superuser or request.user.role in {User.Role.ADMIN, User.Role.SUPER_ADMIN}):
            return Response({"detail": "Only Admin can update company profile details."}, status=status.HTTP_403_FORBIDDEN)
        company = getattr(request.user, "company", None)
        if not company:
            return Response({"detail": "No company associated with user."}, status=status.HTTP_404_NOT_FOUND)
        before = {"name": company.name, "gstin": company.gstin, "rera_number": company.rera_number}
        serializer = CompanySerializer(company, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        updated = serializer.save()
        log_audit(request, "users", "update", "Company", updated.id, before=before, after={"name": updated.name})
        return Response(CompanySerializer(updated).data)


class TeamListCreateView(generics.ListCreateAPIView):
    serializer_class = TeamSerializer
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "users"

    def get_queryset(self):
        company = getattr(self.request.user, "company", None)
        if not company:
            return Team.objects.none()
        return Team.objects.filter(company=company)

    def perform_create(self, serializer):
        team = serializer.save(company=self.request.user.company)
        log_audit(self.request, "users", "create_team", "Team", team.id, after={"name": team.name})


class TeamMemberAssignView(APIView):
    permission_classes = [IsAuthenticated, IsCompanyAdminOrManager]

    @extend_schema(request=TeamMemberManageSerializer)
    def post(self, request):
        serializer = TeamMemberManageSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        company = request.user.company
        target_user = get_object_or_404(User, pk=serializer.validated_data["user_id"], company=company)
        team_id = serializer.validated_data.get("team_id")
        team = get_object_or_404(Team, pk=team_id, company=company) if team_id else None
        target_user.team = team
        target_user.save(update_fields=["team"])
        log_audit(request, "users", "assign_team", "User", target_user.id, after={"team_id": team.id if team else None})
        return Response({"user_id": target_user.id, "team_id": team.id if team else None})


class UserListCreateView(generics.ListCreateAPIView):
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "users"

    def get_queryset(self):
        company = getattr(self.request.user, "company", None)
        if not company:
            return User.objects.none()
        qs = User.objects.filter(company=company).select_related("team")
        scope = self.request.user.has_crm_permission("users", "read")
        return apply_crm_scope_queryset(qs, self.request.user, scope)

    def create(self, request, *args, **kwargs):
        if not (request.user.is_superuser or request.user.role in {User.Role.ADMIN, User.Role.SUPER_ADMIN}):
            return Response({"detail": "Only Admin can invite users."}, status=status.HTTP_403_FORBIDDEN)
        company = request.user.company
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save(company=company, is_active=False)
        setup_obj = EmailActionToken.create_setup_link_token(user)
        out_serializer = UserSerializer(user, context={"setup_token": setup_obj.token})
        log_audit(request, "users", "invite_user", "User", user.id, after={"email": user.email, "role": user.role})
        return Response(out_serializer.data, status=status.HTTP_201_CREATED)


class UserDetailView(generics.RetrieveUpdateDestroyAPIView):
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "users"

    def get_queryset(self):
        company = getattr(self.request.user, "company", None)
        if not company:
            return User.objects.none()
        return User.objects.filter(company=company)


class RoleListView(generics.ListAPIView):
    serializer_class = RoleSerializer
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "users"
    crm_action = "read"

    def get_queryset(self):
        company = getattr(self.request.user, "company", None)
        if not company:
            return Role.objects.none()
        return Role.objects.filter(company=company).prefetch_related("role_permissions__permission")


class RolePermissionScopeUpdateView(APIView):
    permission_classes = [IsAuthenticated, IsCompanyAdmin]

    @extend_schema(request=RolePermissionScopeUpdateSerializer, responses=RolePermissionScopeResponseSerializer)
    def post(self, request, role_id: int):
        company = request.user.company
        role = get_object_or_404(Role, pk=role_id, company=company)
        serializer = RolePermissionScopeUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        perm_id = serializer.validated_data["permission_id"]
        new_scope = serializer.validated_data["scope"]
        rp = get_object_or_404(RolePermission, role=role, permission_id=perm_id)
        old_scope = rp.scope
        rp.scope = new_scope
        rp.save(update_fields=["scope"])
        log_audit(
            request,
            "users",
            "update_permission_scope",
            "RolePermission",
            rp.id,
            before={"scope": old_scope},
            after={"scope": new_scope, "role": role.code},
        )
        return Response(
            {
                "role_id": role.id,
                "permission_id": rp.permission_id,
                "module": rp.permission.module,
                "action": rp.permission.action,
                "scope": rp.scope,
            }
        )


class CompanySettingDetailUpdateView(APIView):
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "gst"

    def get(self, request):
        company = getattr(request.user, "company", None)
        if not company:
            return Response({"detail": "No company associated with user."}, status=status.HTTP_404_NOT_FOUND)
        setting, _ = CompanySetting.objects.get_or_create(company=company)
        return Response(CompanySettingSerializer(setting).data)

    def patch(self, request):
        if not (request.user.is_superuser or request.user.role in {User.Role.ADMIN, User.Role.ACCOUNTS}):
            return Response({"detail": "Only Admin or Accounts can update settings."}, status=status.HTTP_403_FORBIDDEN)
        company = getattr(request.user, "company", None)
        setting, _ = CompanySetting.objects.get_or_create(company=company)
        serializer = CompanySettingSerializer(setting, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        updated = serializer.save()
        log_audit(request, "gst", "update_settings", "CompanySetting", updated.id)
        return Response(CompanySettingSerializer(updated).data)


class SubscriptionDetailView(APIView):
    permission_classes = [IsAuthenticated, HasCRMPermission]
    crm_module = "users"
    crm_action = "read"

    def get(self, request):
        company = getattr(request.user, "company", None)
        if not company:
            return Response({"detail": "No company associated with user."}, status=status.HTTP_404_NOT_FOUND)
        sub, _ = Subscription.objects.get_or_create(company=company)
        return Response(SubscriptionSerializer(sub).data)


class AuditLogListView(generics.ListAPIView):
    serializer_class = AuditLogSerializer
    permission_classes = [IsAuthenticated, IsCompanyAdmin]

    def get_queryset(self):
        company = getattr(self.request.user, "company", None)
        if not company:
            return AuditLog.objects.none()
        return AuditLog.objects.filter(company=company).select_related("actor")


class MarketplaceWebhookView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        expected_secret = getattr(settings, "MARKETPLACE_WEBHOOK_SECRET", "")
        provided_sig = request.headers.get("X-Webhook-Signature", "")
        if expected_secret and not hmac.compare_digest(provided_sig, expected_secret):
            return Response({"detail": "Invalid webhook signature."}, status=status.HTTP_401_UNAUTHORIZED)

        source = (request.data.get("source") or "marketplace").strip()
        external_lead_id = (request.data.get("external_lead_id") or "").strip()
        lead_name = (request.data.get("lead_name") or "").strip()
        phone = (request.data.get("phone") or "").strip()

        if not external_lead_id or not lead_name or not phone:
            return Response({"detail": "external_lead_id, lead_name, and phone are required."}, status=status.HTTP_400_BAD_REQUEST)

        company_id = request.data.get("company_id")
        company = Company.objects.filter(pk=company_id).first() if company_id else Company.objects.order_by("id").first()
        if not company:
            return Response({"detail": "Target company not found."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            event, created = WebhookEventLog.objects.get_or_create(
                company=company,
                source=source,
                external_lead_id=external_lead_id,
                defaults={
                    "lead_name": lead_name,
                    "phone": phone,
                    "email": request.data.get("email") or "",
                    "project_code": request.data.get("project_code") or "",
                    "budget_min_paise": request.data.get("budget_min_paise"),
                    "budget_max_paise": request.data.get("budget_max_paise"),
                    "notes": request.data.get("notes") or "",
                    "raw_payload": dict(request.data),
                    "processed_status": "ingested",
                },
            )
        except IntegrityError:
            event = WebhookEventLog.objects.get(company=company, source=source, external_lead_id=external_lead_id)
            created = False

        return Response(
            {
                "id": event.id,
                "created": created,
                "processed_status": event.processed_status,
                "source": event.source,
                "external_lead_id": event.external_lead_id,
            },
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )
