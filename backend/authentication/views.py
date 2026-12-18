"""
Authentication Views
JWT login, user profile, registration (admin only), tenant listing.
"""

import os
import requests
from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.views import TokenObtainPairView
from rest_framework_simplejwt.tokens import RefreshToken

from .models import User, Tenant
from .serializers import (
    CyberShieldTokenObtainPairSerializer,
    UserProfileSerializer,
    UserRegistrationSerializer,
    TenantSerializer,
)
from .permissions import IsSuperAdmin, IsSysAdmin


from cybershield_core.ip_utils import get_client_ip
from cybershield_core.throttles import TrustedIPScopedRateThrottle


class CyberShieldTokenObtainPairView(TokenObtainPairView):
    """Custom login view returning JWT pair + embedded user profile."""
    serializer_class = CyberShieldTokenObtainPairSerializer
    throttle_classes = [TrustedIPScopedRateThrottle]
    throttle_scope = "login_attempts"

    def post(self, request, *args, **kwargs):
        response = super().post(request, *args, **kwargs)
        # Log the login IP for the user and set cookies
        if response.status_code == 200:
            access_token = response.data.get("access")
            refresh_token = response.data.get("refresh")

            response.set_cookie(
                key="access_token",
                value=access_token,
                httponly=True,
                secure=False,
                samesite="Strict",
                max_age=3600,
            )
            response.set_cookie(
                key="refresh_token",
                value=refresh_token,
                httponly=True,
                secure=False,
                samesite="Strict",
                max_age=7*24*3600,
            )

            # Log the IP using the user id already returned in the response —
            # avoids a redundant second authentication call that caused a 500.
            user_data = response.data.get("user", {})
            user_id = user_data.get("id") if isinstance(user_data, dict) else None
            if user_id:
                ip = get_client_ip(request)
                User.objects.filter(pk=user_id).update(last_login_ip=ip)
        return response



class UserProfileView(generics.RetrieveUpdateAPIView):
    """GET /api/auth/me/ — Retrieve or update current user profile."""
    serializer_class = UserProfileSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        return self.request.user


class UserRegistrationView(generics.CreateAPIView):
    """
    POST /api/auth/register/ — Public self-registration for new users and organizations.

    Rate-limited to 10 registrations per IP per hour (ScopedRateThrottle: 'registration')
    to prevent automated tenant flooding and bulk account-generation attacks.
    """
    serializer_class = UserRegistrationSerializer
    permission_classes = [permissions.AllowAny]
    throttle_classes = [TrustedIPScopedRateThrottle]
    throttle_scope = "registration"

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        return Response(
            UserProfileSerializer(user).data,
            status=status.HTTP_201_CREATED,
        )


class TenantListView(generics.ListAPIView):
    """GET /api/auth/tenants/ — Public tenant list for login page selector."""
    serializer_class = TenantSerializer
    permission_classes = [permissions.AllowAny]
    queryset = Tenant.objects.filter(is_active=True).order_by("name")


class DebugIPHeadersView(APIView):
    """
    TEMPORARY (Task 12 Step 1): Admin-only diagnostic endpoint to inspect raw
    proxy headers on Render vs Vercel rewrite. Remove after proxy measurement.
    """
    permission_classes = [permissions.IsAuthenticated, IsSysAdmin]

    def get(self, request, *args, **kwargs):
        from django.conf import settings as django_settings

        if os.environ.get("ENABLE_DEBUG_IP", "false").strip().lower() != "true":
            return Response({"detail": "Not found."}, status=status.HTTP_404_NOT_FOUND)

        return Response(
            {
                "remote_addr": request.META.get("REMOTE_ADDR"),
                "x_forwarded_for": request.META.get("HTTP_X_FORWARDED_FOR"),
                "x_real_ip": request.META.get("HTTP_X_REAL_IP"),
                "forwarded": request.META.get("HTTP_FORWARDED"),
                "resolved_client_ip": get_client_ip(request),
                "trusted_proxy_count": getattr(django_settings, "TRUSTED_PROXY_COUNT", 0),
            },
            status=status.HTTP_200_OK,
        )


class GoogleLoginView(APIView):
    """
    POST /api/auth/google/
    Authenticate user using a Google OAuth2 access token.
    Validates token via Google userinfo endpoint.
    Creates account and tenant dynamically if they do not exist.
    """
    permission_classes = [permissions.AllowAny]

    def post(self, request, *args, **kwargs):
        access_token = request.data.get("credential")
        if not access_token:
            return Response(
                {"detail": "credential (Google access token) is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Validate with Google
        try:
            resp = requests.get(
                "https://www.googleapis.com/oauth2/v3/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=10,
            )
            if resp.status_code != 200:
                return Response(
                    {"detail": f"Failed to verify Google access token. Google returned: {resp.text}"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            user_info = resp.json()
        except Exception as e:
            return Response(
                {"detail": f"Error validating token with Google: {str(e)}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        email = user_info.get("email")
        if not email:
            return Response(
                {"detail": "Email not returned by Google OAuth query."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        first_name = user_info.get("given_name", "Google")
        last_name = user_info.get("family_name", "User")

        # Find or create User
        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            # Resolve or create a tenant dynamically based on email domain
            email_domain = email.split("@")[-1]
            if email_domain not in ("gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com"):
                tenant_name = email_domain.split(".")[0].capitalize()
                tenant_slug = email_domain.split(".")[0]
                tenant, _ = Tenant.objects.get_or_create(
                    slug=tenant_slug,
                    defaults={"name": f"{tenant_name} Org", "industry": "Technology"}
                )
            else:
                tenant = Tenant.objects.first()
                if not tenant:
                    tenant = Tenant.objects.create(name="Default Org", slug="default")

            user = User.objects.create_user(
                email=email,
                first_name=first_name,
                last_name=last_name,
                role=User.Role.ANALYST,
                tenant=tenant,
            )

        # Generate tokens
        refresh = RefreshToken.for_user(user)
        refresh["role"] = user.role
        refresh["tenant_id"] = str(user.tenant_id) if user.tenant_id else None
        refresh["tenant_name"] = user.tenant.name if user.tenant else None
        refresh["full_name"] = user.get_full_name()

        response = Response({
            "access": str(refresh.access_token),
            "refresh": str(refresh),
            "user": UserProfileSerializer(user).data
        }, status=status.HTTP_200_OK)

        response.set_cookie(
            key="access_token",
            value=str(refresh.access_token),
            httponly=True,
            secure=False,
            samesite="Strict",
            max_age=3600,
        )
        response.set_cookie(
            key="refresh_token",
            value=str(refresh),
            httponly=True,
            secure=False,
            samesite="Strict",
            max_age=7*24*3600,
        )
        return response


from rest_framework_simplejwt.views import TokenRefreshView, TokenBlacklistView
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError
from django.contrib.auth import get_user_model
from .serializers import CyberShieldTokenRefreshSerializer

class CookieTokenRefreshView(TokenRefreshView):
    """
    Custom token refresh view that reads the refresh token from a cookie
    and writes the rotated tokens back into browser cookies.
    Cleans up stale cookies and returns HTTP 401 if user no longer exists or token is invalid.
    """
    serializer_class = CyberShieldTokenRefreshSerializer

    def post(self, request, *args, **kwargs):
        refresh_token = request.COOKIES.get("refresh_token")
        if refresh_token and "refresh" not in request.data:
            if hasattr(request.data, "_mutable") and not request.data._mutable:
                request.data._mutable = True
                request.data["refresh"] = refresh_token
                request.data._mutable = False
            elif isinstance(request.data, dict):
                request.data["refresh"] = refresh_token
            else:
                try:
                    request.data["refresh"] = refresh_token
                except Exception:
                    pass

        try:
            response = super().post(request, *args, **kwargs)
        except (InvalidToken, TokenError, get_user_model().DoesNotExist):
            response = Response(
                {"detail": "Token is invalid or user no longer exists.", "code": "token_not_valid"},
                status=status.HTTP_401_UNAUTHORIZED,
            )
            response.delete_cookie("access_token")
            response.delete_cookie("refresh_token")
            return response

        if response.status_code == 200:
            access_token = response.data.get("access")
            response.set_cookie(
                key="access_token",
                value=access_token,
                httponly=True,
                secure=False,
                samesite="Strict",
                max_age=3600,
            )
            new_refresh = response.data.get("refresh")
            if new_refresh:
                response.set_cookie(
                    key="refresh_token",
                    value=new_refresh,
                    httponly=True,
                    secure=False,
                    samesite="Strict",
                    max_age=7*24*3600,
                )
        else:
            response.delete_cookie("access_token")
            response.delete_cookie("refresh_token")

        return response


class CookieTokenBlacklistView(TokenBlacklistView):
    """
    Custom token blacklist view that logs out the user
    by blacklisting the refresh token and deleting the JWT cookies.
    """
    def post(self, request, *args, **kwargs):
        refresh_token = request.COOKIES.get("refresh_token")
        if refresh_token and "refresh" not in request.data:
            if hasattr(request.data, "_mutable") and not request.data._mutable:
                request.data._mutable = True
                request.data["refresh"] = refresh_token
                request.data._mutable = False
            elif isinstance(request.data, dict):
                request.data["refresh"] = refresh_token
            else:
                try:
                    request.data["refresh"] = refresh_token
                except Exception:
                    pass

        try:
            response = super().post(request, *args, **kwargs)
        except Exception:
            response = Response({"detail": "Successfully logged out."}, status=status.HTTP_200_OK)

        response.delete_cookie("access_token")
        response.delete_cookie("refresh_token")
        return response



from datetime import timedelta
import logging
import secrets
import uuid

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils import timezone

from cybershield_core.throttles import PasswordResetEmailThrottle, PasswordResetIPThrottle
from .email_service import send_email
from .models import PasswordResetOTP
from .serializers import PasswordResetRequestSerializer, PasswordResetConfirmSerializer

_GENERIC_RESET_MESSAGE = (
    "If an active eligible account matches that email, a 6-digit verification code has been sent."
)
_INVALID_OTP_MESSAGE = "Invalid or expired verification code."
_DEMO_EMAIL_SUFFIX = "@cybershield.demo"
_reset_logger = logging.getLogger("cybershield.auth.reset")


class PasswordResetRequestView(APIView):
    """
    POST /api/auth/password-reset/request/
    Accepts an email, generates a 6-digit salted-HMAC OTP, and emails it over HTTPS.
    Always returns the same 200 message to prevent user enumeration.
    """

    permission_classes = [permissions.AllowAny]
    throttle_classes = [PasswordResetIPThrottle, PasswordResetEmailThrottle]

    def post(self, request, *args, **kwargs):
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"].strip().lower()

        if email.endswith(_DEMO_EMAIL_SUFFIX):
            return Response({"detail": _GENERIC_RESET_MESSAGE}, status=status.HTTP_200_OK)

        user = User.objects.filter(email__iexact=email, is_active=True).first()
        if user is None:
            return Response({"detail": _GENERIC_RESET_MESSAGE}, status=status.HTTP_200_OK)

        otp = f"{secrets.randbelow(1_000_000):06d}"
        record_id = uuid.uuid4()
        expires_at = timezone.now() + timedelta(minutes=PasswordResetOTP.EXPIRY_MINUTES)
        otp_hash = PasswordResetOTP.compute_hash(record_id, user.pk, otp)

        with transaction.atomic():
            PasswordResetOTP.objects.filter(
                user=user,
                is_used=False,
                is_invalidated=False,
            ).update(is_invalidated=True)
            PasswordResetOTP.objects.create(
                id=record_id,
                user=user,
                otp_hash=otp_hash,
                expires_at=expires_at,
            )

        greeting = user.first_name or "Operator"
        body = (
            f"Hello {greeting},\n\n"
            f"Your CyberShield password reset code is: {otp}\n\n"
            f"This code expires in {PasswordResetOTP.EXPIRY_MINUTES} minutes and can be used once.\n"
            f"If you did not request a password reset, you can safely ignore this message."
        )
        sent = send_email(user.email, "CyberShield Password Reset Code", body)
        if not sent:
            _reset_logger.warning("Password reset OTP email dispatch failed for user_id=%s", user.pk)

        return Response({"detail": _GENERIC_RESET_MESSAGE}, status=status.HTTP_200_OK)


class PasswordResetConfirmView(APIView):
    """
    POST /api/auth/password-reset/confirm/
    Verifies {email, otp, new_password} in constant time with 5-attempt lockout,
    enforces Django password validators, and marks the OTP used atomically.
    """

    permission_classes = [permissions.AllowAny]

    def post(self, request, *args, **kwargs):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"].strip().lower()
        otp = serializer.validated_data["otp"].strip()
        new_password = serializer.validated_data["new_password"]

        if email.endswith(_DEMO_EMAIL_SUFFIX):
            return Response({"detail": _INVALID_OTP_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)

        user = User.objects.filter(email__iexact=email, is_active=True).first()
        if user is None:
            return Response({"detail": _INVALID_OTP_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)

        now = timezone.now()
        with transaction.atomic():
            otp_record = (
                PasswordResetOTP.objects.select_for_update()
                .filter(user=user, is_used=False, is_invalidated=False)
                .order_by("-created_at")
                .first()
            )
            if otp_record is None:
                return Response({"detail": _INVALID_OTP_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)

            if otp_record.expires_at <= now:
                otp_record.is_invalidated = True
                otp_record.save(update_fields=["is_invalidated"])
                return Response({"detail": _INVALID_OTP_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)

            if otp_record.attempts >= PasswordResetOTP.MAX_ATTEMPTS:
                otp_record.is_invalidated = True
                otp_record.save(update_fields=["is_invalidated"])
                return Response({"detail": _INVALID_OTP_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)

            if not otp_record.verify_otp(otp):
                otp_record.attempts += 1
                update_fields = ["attempts"]
                if otp_record.attempts >= PasswordResetOTP.MAX_ATTEMPTS:
                    otp_record.is_invalidated = True
                    update_fields.append("is_invalidated")
                otp_record.save(update_fields=update_fields)
                return Response({"detail": _INVALID_OTP_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)

            try:
                validate_password(new_password, user=user)
            except DjangoValidationError as exc:
                return Response(
                    {"new_password": list(exc.messages)},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            user.set_password(new_password)
            user.save(update_fields=["password"])

            otp_record.is_used = True
            otp_record.used_at = now
            otp_record.save(update_fields=["is_used", "used_at"])
            PasswordResetOTP.objects.filter(
                user=user,
                is_used=False,
                is_invalidated=False,
            ).exclude(pk=otp_record.pk).update(is_invalidated=True)

            if "rest_framework_simplejwt.token_blacklist" in settings.INSTALLED_APPS:
                from rest_framework_simplejwt.token_blacklist.models import (
                    BlacklistedToken,
                    OutstandingToken,
                )

                for outstanding in OutstandingToken.objects.filter(user=user):
                    BlacklistedToken.objects.get_or_create(token=outstanding)

        return Response(
            {"detail": "Password has been reset successfully."},
            status=status.HTTP_200_OK,
        )
