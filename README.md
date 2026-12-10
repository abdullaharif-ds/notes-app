# Card Catalog Notes (Flask + SQLite)

Synent Technologies Internship, Task 9. Built by **Abdullah Arif**.

A multi-user notes app. Each note is shown as a library index card.

## Features
- Register, log in and log out, with hashed passwords and 12-hour sessions
- Create, edit and delete notes, each visible only to its owner
- **Pin** important notes, **search** titles and content, and **page** through long lists
- CSRF protection, login throttling, input limits, a strict Content-Security-Policy and secure cookies
- 19 automated tests (`pytest`)

## Run it
```bash
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python app.py                                        # http://127.0.0.1:5000
```
Optional environment variables:

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | Signs session cookies. If unset, a random key is created once in `instance/secret_key`. |
| `TRUST_PROXY=1` | Set when running behind a reverse proxy (nginx, Render, Heroku). |
| `COOKIE_SECURE=1` | Only send cookies over HTTPS. Turn this on in production. |
| `DATABASE_PATH` | Custom location for the SQLite file. |
| `FLASK_DEBUG=1` | Debug mode. Local use only. |

Production: `pip install gunicorn` then `gunicorn app:app` behind HTTPS.
Old v1 databases upgrade automatically on first start.

## Tests
```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Structure
```
app.py          routes, auth, security hooks
database.py     connections, schema, migrations
templates/      Jinja2 pages (base, login, register, dashboard, note_form, error)
static/         style.css, app.js
tests/          pytest suite
```

## Security notes
- Every query is parameterized, and every note query also checks `user_id`.
- Jinja2 escapes all note text. The CSP blocks inline scripts.
- Failed logins are limited to 5 per username and 20 per IP in 5 minutes. The counters are stored in SQLite, so all workers share them.
- Known limits: no email verification, password reset or two-factor login (these need an email service or authenticator app).
