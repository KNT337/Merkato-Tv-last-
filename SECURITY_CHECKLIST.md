# Merkato TV Shopping — Security & Governance Checklist

## 1. Architecture & Isolation
- [x] Separate admin entry (`admin.html` + `src/admin/`) from public storefront (`index.html` + `src/`).
- [x] Zero admin routes or links in storefront React navigation, footer, or bundle.
- [x] No hardcoded default passwords, demo passwords, or exposed secrets in code or `.env.example`.
- [x] `helmet`, strict `X-Frame-Options: DENY`, `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store`, and rate limiting on auth & public gate forms.
- [x] All `process.env.SESSION_SECRET` / `PHRASE_PEPPER` checks enforce production failure if unconfigured.

## 2. Role Hierarchy & 3-Controller Cap
- [x] Exactly **1 CEO** (`Owner / Super Admin`) and **0–2 Managers** (`General Manager`), enforced at both Express API and SQLite trigger levels (`trg_one_ceo_insert`, `trg_two_managers_insert`, etc.).
- [x] Only CEO can appoint, modify, suspend, demote, or remove Managers.
- [x] Second-controller confirmation required for inviting new staff once 2+ controllers exist.
- [x] Server computes allowed sidebar `menuItems` in `/api/admin/me` and enforces RBAC on every `/api/admin/*` route.
- [x] Accountant and lower-privilege roles receive server-masked order PII and omitted customer records.

## 3. Hidden Door & Multi-Factor Authentication
- [x] Proof-of-Work (`GET /api/security/challenge`, SHA-256) protects `POST /api/contact` and `POST /api/products/:id/reviews`.
- [x] Constant-shape `201` response, timing equalization, and fixed-length opaque `mtv_gate` `HttpOnly` cookie on misses vs matches.
- [x] Private personal access phrases hashed with `HMAC-SHA256` lookup + `scrypt` verification; never stored in inquiries or reviews.
- [x] Controllers require personal password + `otplib` TOTP authenticator code (or 1-time recovery code).
- [x] Non-controller staff require controller approval -> one-time 6-digit code (3-minute TTL, 3-attempt account lock).
- [x] Direct `POST /api/admin/login` disabled (`403`).

## 4. Management Panel & Maker-Checker Workflow
- [x] `/admin/management` gated behind dedicated Management Password step-up (`10-min` TTL) and re-confirmation on destructive actions.
- [x] Staff product creates, edits, deletions, and promotional banners queue in `product_revisions` / `promotion_revisions` (`pending`) and require a *different* controller's approval.
- [x] Public storefront queries, `/sitemap.xml`, and `POST /api/orders` strictly filter `status = 'approved' AND (publish_at IS NULL OR publish_at <= now)`.
- [x] Public product reviews start `pending` and require moderation before display.

## 5. Sessions, Audit Chain & Backups
- [x] Bearer tokens stored strictly in React memory (`AdminAuthContext`), validated server-side against `admin_sessions` (device/IP prefix binding, idle timeout, instant revocation, Emergency Security Lock).
- [x] Tamper-evident hash-chained `admin_activity_logs` protected by append-only SQLite `UPDATE`/`DELETE` `ABORT` triggers.
- [x] Automated daily online SQLite backups + CEO-only manual backup/download in `data/backups/`.
