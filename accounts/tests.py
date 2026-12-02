import pyotp
from django.test import override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from .models import User


@override_settings(MARKETPLACE_WEBHOOK_SECRET="test-secret", DEBUG=True)
class Module1V2Tests(APITestCase):
    def setUp(self):
        res = self.client.post(
            reverse("auth-company-signup"),
            {
                "company_name": "Skyline Builders",
                "rera_number": "TN/01/Building/0001/2026",
                "gstin": "33AABCS1234F1Z5",
                "admin_full_name": "Rishi Admin",
                "email": "admin@skyline.test",
                "phone": "9876543210",
                "password": "StrongPassword123!",
            },
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        self.admin_token = res.data["access"]

    def _auth(self, token):
        return {"HTTP_AUTHORIZATION": f"Bearer {token}"}

    def test_admin_authenticator_2fa_and_superset_embed(self):
        setup_res = self.client.get(reverse("auth-authenticator"), **self._auth(self.admin_token))
        self.assertEqual(setup_res.status_code, status.HTTP_200_OK)
        secret = setup_res.data["secret"]

        code = pyotp.TOTP(secret).now()
        verify_res = self.client.post(reverse("auth-authenticator"), {"code": code}, format="json", **self._auth(self.admin_token))
        self.assertEqual(verify_res.status_code, status.HTTP_200_OK)

        step1 = self.client.post(reverse("auth-login"), {"email": "admin@skyline.test", "password": "StrongPassword123!"}, format="json")
        self.assertTrue(step1.data.get("requires_totp"))

        step2 = self.client.post(
            reverse("auth-login"),
            {"email": "admin@skyline.test", "password": "StrongPassword123!", "totp_code": pyotp.TOTP(secret).now()},
            format="json",
        )
        self.assertIn("access", step2.data)

        embed = self.client.get(reverse("dashboard-superset-embed"), **self._auth(step2.data["access"]))
        self.assertEqual(embed.status_code, status.HTTP_200_OK)
        self.assertIn("company_id =", embed.data["rls_filters"][0]["clause"])

    def test_24h_setup_link_and_30m_reset_link(self):
        invite = self.client.post(
            reverse("users-list-create"),
            {"full_name": "Karthik Exec", "email": "karthik@skyline.test", "phone": "9876500011", "role": User.Role.SALES_EXECUTIVE},
            format="json",
            **self._auth(self.admin_token),
        )
        self.assertEqual(invite.status_code, status.HTTP_201_CREATED)
        setup_token = invite.data["setup_link"].split("token=")[1]

        confirm = self.client.post(
            reverse("auth-setup-link-confirm"),
            {"token": setup_token, "password": "ExecPassword123!"},
            format="json",
        )
        self.assertEqual(confirm.status_code, status.HTTP_200_OK)

        reset_req = self.client.post(reverse("auth-password-reset-request"), {"email": "karthik@skyline.test"}, format="json")
        reset_token = reset_req.data["debug_reset_token"]
        reset_done = self.client.post(
            reverse("auth-password-reset-confirm"),
            {"token": reset_token, "new_password": "UpdatedExecPassword123!"},
            format="json",
        )
        self.assertEqual(reset_done.status_code, status.HTTP_200_OK)
