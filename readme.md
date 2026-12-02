# Real Estate & Builder CRM — Module 1 (v2.0)

Built by **Rishi (Backend M1)** for **Real Estate & Builder CRM v2.0**:
- **Database:** PostgreSQL (`DATABASE_URL` via Supabase in dev / Azure PostgreSQL Flexible B1MS in prod)
- **Auth (Zero Paid OTP):**
  - Password login + JWT (`djangorestframework-simplejwt`)
  - Mandatory Authenticator App 2FA (`pyotp` + `qrcode`) for `admin` and `accounts`
  - WebAuthn Passkeys (`py_webauthn`) for fingerprint / face sign-in
  - Microsoft Entra ID SSO (`POST /api/v1/auth/microsoft/`)
  - One-time 24-hour email setup link for invited users & channel partners
  - Single-use 30-minute email password reset link (Brevo SMTP)
- **Superset Embed API:** `GET /api/v1/dashboard/superset-embed/` returning `company_id` & role-scoped RLS filters
- **API Tester:** Open `api_tester.html` in your browser against `http://127.0.0.1:8000`

## Quick Start
```bash
cp .env.example .env
pip install -r requirements.txt
python manage.py makemigrations accounts
python manage.py migrate
python manage.py test accounts
python manage.py runserver 127.0.0.1:8000
```
