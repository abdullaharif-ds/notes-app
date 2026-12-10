# Project Report: Card Catalog Notes App (Flask + SQLite)

**Intern:** Abdullah Arif
**Internship:** Synent Technologies, Python Development Internship
**Task:** Task 9 (Advanced Level)

## 1. Objective
Build a full-stack web app with user registration, login and session handling, plus a core CRUD feature (personal notes) stored in SQLite, with a simple responsive interface.

## 2. Requirements
| Requirement | Status |
|---|---|
| Registration and login | Done |
| Session handling | Done (signed cookies, 12-hour lifetime) |
| Core feature (notes: create, read, edit, delete) | Done |
| Database for users and records | Done (SQLite) |
| Simple, responsive UI | Done |
| Extras | Pin notes, search, pagination, error pages |

## 3. Tech stack
Python 3, Flask, SQLite (`sqlite3`), Jinja2 templates, hand-written CSS, one small JavaScript file. Tests use pytest.

## 4. Design
**Database.** Three tables: `users`, `notes` (foreign key to users, `ON DELETE CASCADE`) and `login_attempts` (used for login throttling). A built-in upgrade step adds new columns to databases created by version 1 without losing data.

**Authentication.** Passwords are hashed with Werkzeug (PBKDF2). Login clears the old session first, which prevents session fixation. Usernames are case-insensitive and limited to letters, numbers and underscores.

**Authorization.** Every note query includes `user_id`, so one user cannot read, edit, pin or delete another user's notes by guessing IDs (they receive a 404).

**Interface.** Notes look like library index cards (navy, brass and paper palette, Lora and JetBrains Mono fonts). The layout is responsive and has visible keyboard focus and reduced-motion support.

## 5. Security measures
| Risk | Measure |
|---|---|
| Forged sessions | Secret key from `SECRET_KEY`, or a random key stored once in `instance/secret_key` (owner-only permissions). Nothing is hardcoded. |
| Cross-site request forgery | Token on every form, checked on every POST. Logout is POST-only. |
| Brute force and password spraying | 5 failures per username and 20 per IP, within 5 minutes. Counters are stored in SQLite, so they are shared by all workers. |
| Username discovery | A dummy password check keeps response times similar for unknown users. |
| SQL injection | Every query is parameterized. Search wildcards are escaped. |
| Cross-site scripting | Jinja2 escapes all output. The Content-Security-Policy blocks inline scripts. |
| Clickjacking and sniffing | `X-Frame-Options`, `X-Content-Type-Options`, `frame-ancestors 'none'`. |
| Oversized input | Request limit of 64 KB. Titles up to 100 characters, notes up to 5000, passwords 8 to 128. |
| Cookie theft | `HttpOnly`, `SameSite=Lax`, and `Secure` when `COOKIE_SECURE=1`. |
| Open redirects | The pin action only returns to pages on the same site. |
| Stale pages | `Cache-Control: no-store` for logged-in pages. |

## 6. Testing
19 automated pytest tests cover: registration rules, login and logout, CSRF on every action, note privacy between users, XSS, SQL-injection attempts, input limits, throttling across two workers, password spraying, oversized requests, redirect safety, cookie flags, key persistence, and upgrading a version 1 database. The app was also run on a real two-worker gunicorn server and exercised over HTTP (register, login, create, search, pin, delete, logout, lockout).

## 7. Known limits
- No password reset, email verification or two-factor login. These need an email service or an authenticator app.
- Set `COOKIE_SECURE=1` and use HTTPS when deploying publicly.
- SQLite suits small deployments. Larger ones should move to PostgreSQL.

## 8. Conclusion
The app meets every requirement of the task and adds search, pinning and pagination, with a security design checked by automated tests.
