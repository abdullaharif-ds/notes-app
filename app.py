"""
app.py
------
Card Catalog - a Flask + SQLite notes app.

Features: registration/login, per-user notes (CRUD), pinning, search, pagination.
Security: CSRF tokens, login throttling, strict input validation, secure cookies,
security headers (CSP), per-request DB connections, ownership checks on every query.

Run:  SECRET_KEY=<long random string> python app.py
Author: Abdullah Arif - Synent Technologies Internship, Task 9
"""
import logging
import math
import os
import re
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from database import DEFAULT_DB_PATH, close_db, get_db, init_db

PER_PAGE = 9
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
MIN_PASSWORD, MAX_PASSWORD = 8, 128
MAX_TITLE, MAX_CONTENT = 100, 5000
MAX_FAILS, MAX_FAILS_PER_IP, LOCK_SECONDS = 5, 20, 300

# Hash checked when the username does not exist, so response time doesn't reveal valid usernames.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def load_secret_key(instance_path):
    """SECRET_KEY env var, else a random key generated once and kept in instance/secret_key (mode 600)."""
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    path = os.path.join(instance_path, "secret_key")
    try:
        with open(path, encoding="utf-8") as fh:
            key = fh.read().strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        os.makedirs(instance_path, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(key)
    except OSError:
        logging.warning("Could not store a secret key; sessions will reset on restart. Set SECRET_KEY.")
    return key


def create_app(test_config=None):
    app = Flask(__name__)
    if os.environ.get("TRUST_PROXY") == "1":  # behind nginx/Render/Heroku: trust one proxy hop
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config.update(
        SECRET_KEY=(test_config or {}).get("SECRET_KEY") or load_secret_key(app.instance_path),
        DATABASE=os.environ.get("DATABASE_PATH", DEFAULT_DB_PATH),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",  # set to 1 behind HTTPS
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    init_db(app.config["DATABASE"])
    app.teardown_appcontext(close_db)

    # ----------------------------------------------------------------- helpers
    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_urlsafe(32)
        return session["_csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def attempt_keys(username):
        ip = request.remote_addr or "?"
        return f"ip:{ip}", f"user:{ip}|{username.lower()}"

    def is_locked(username):
        """Throttle state lives in SQLite, so it is shared by all workers and survives restarts."""
        ip_key, user_key = attempt_keys(username)
        db = get_db()
        with db:
            db.execute("DELETE FROM login_attempts WHERE ts < ?", (time.time() - LOCK_SECONDS,))
        count = lambda k: db.execute("SELECT COUNT(*) FROM login_attempts WHERE key = ?", (k,)).fetchone()[0]
        return count(user_key) >= MAX_FAILS or count(ip_key) >= MAX_FAILS_PER_IP

    def record_failure(username):
        db = get_db()
        with db:
            db.executemany("INSERT INTO login_attempts (key, ts) VALUES (?, ?)",
                           [(k, time.time()) for k in attempt_keys(username)])

    def clear_failures(username):
        db = get_db()
        with db:
            db.execute("DELETE FROM login_attempts WHERE key = ?", (attempt_keys(username)[1],))

    def validate_note(title, content):
        if not title or not content:
            return "Both title and content are required."
        if len(title) > MAX_TITLE:
            return f"Title must be {MAX_TITLE} characters or fewer."
        if len(content) > MAX_CONTENT:
            return f"Content must be {MAX_CONTENT} characters or fewer."
        return None

    # ---------------------------------------------------------- request hooks
    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            sent = request.form.get("_csrf", "").encode()
            expected = session.get("_csrf", "").encode()
            if not sent or not expected or not secrets.compare_digest(sent, expected):
                abort(400, "Your session expired or the form was invalid. Please try again.")

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
        )
        if "user_id" in session:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def client_error(err):
        return render_template("error.html", code=err.code, message=err.description), err.code

    @app.errorhandler(500)
    def server_error(_err):
        return render_template("error.html", code=500, message="Something went wrong on our side."), 500

    # -------------------------------------------------------------------- auth
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            error = None
            if not USERNAME_RE.match(username):
                error = "Username must be 3-32 characters: letters, numbers and underscores only."
            elif not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
                error = f"Password must be {MIN_PASSWORD}-{MAX_PASSWORD} characters long."
            elif password != request.form.get("confirm_password", ""):
                error = "Passwords do not match."
            if error is None:
                db = get_db()
                try:
                    if db.execute("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone():
                        raise sqlite3.IntegrityError("duplicate username")
                    with db:
                        db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                                   (username, generate_password_hash(password)))
                except sqlite3.IntegrityError:
                    error = "That username is already taken."
                else:
                    flash("Account created. Please log in.", "success")
                    return redirect(url_for("login"))
            flash(error, "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()[:64]
            password = request.form.get("password", "")[:MAX_PASSWORD]
            if is_locked(username):
                flash("Too many failed attempts. Try again in a few minutes.", "error")
                return render_template("login.html"), 429
            user = get_db().execute(
                "SELECT id, username, password_hash FROM users WHERE username = ? COLLATE NOCASE",
                (username,)).fetchone()
            ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
            if user and ok:
                clear_failures(username)
                session.clear()  # prevents session fixation
                session.permanent = True
                session["user_id"], session["username"] = user["id"], user["username"]
                flash(f"Welcome back, {user['username']}!", "success")
                return redirect(url_for("dashboard"))
            record_failure(username)
            flash("Invalid username or password.", "error")
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])  # POST only, so another site can't log you out
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------- notes
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if "user_id" in session else "login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        q = request.args.get("q", "").strip()[:100]
        where, params = "user_id = ?", [session["user_id"]]
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where += " AND (title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\')"
            params += [like, like]
        db = get_db()
        # `where` is built only from the fixed fragments above; user input is always a bound parameter.
        total = db.execute(f"SELECT COUNT(*) FROM notes WHERE {where}", params).fetchone()[0]
        pages = max(math.ceil(total / PER_PAGE), 1)
        page = min(max(request.args.get("page", 1, type=int), 1), pages)
        notes = db.execute(
            f"SELECT * FROM notes WHERE {where} ORDER BY pinned DESC, updated_at DESC, id DESC LIMIT ? OFFSET ?",
            params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
        return render_template("dashboard.html", notes=notes, q=q, page=page, pages=pages,
                               total=total, offset=(page - 1) * PER_PAGE)

    @app.route("/notes/new", methods=["GET", "POST"])
    @login_required
    def new_note():
        values = {"title": "", "content": ""}
        if request.method == "POST":
            values = {"title": request.form.get("title", "").strip(),
                      "content": request.form.get("content", "").strip()}
            error = validate_note(**values)
            if error is None:
                db = get_db()
                with db:
                    db.execute("INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)",
                               (session["user_id"], values["title"], values["content"]))
                flash("Note created.", "success")
                return redirect(url_for("dashboard"))
            flash(error, "error")
        return render_template("note_form.html", editing=False, values=values, form_action=url_for("new_note"))

    @app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_note(note_id):
        db = get_db()
        note = db.execute("SELECT * FROM notes WHERE id = ? AND user_id = ?",
                          (note_id, session["user_id"])).fetchone()
        if note is None:
            abort(404, "Note not found.")
        values = {"title": note["title"], "content": note["content"]}
        if request.method == "POST":
            values = {"title": request.form.get("title", "").strip(),
                      "content": request.form.get("content", "").strip()}
            error = validate_note(**values)
            if error is None:
                with db:
                    db.execute("UPDATE notes SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP "
                               "WHERE id = ? AND user_id = ?",
                               (values["title"], values["content"], note_id, session["user_id"]))
                flash("Note updated.", "success")
                return redirect(url_for("dashboard"))
            flash(error, "error")
        return render_template("note_form.html", editing=True, values=values,
                               form_action=url_for("edit_note", note_id=note_id))

    @app.route("/notes/<int:note_id>/pin", methods=["POST"])
    @login_required
    def pin_note(note_id):
        db = get_db()
        with db:
            db.execute("UPDATE notes SET pinned = 1 - pinned WHERE id = ? AND user_id = ?",
                       (note_id, session["user_id"]))
        return redirect(request.referrer if _same_site(request.referrer) else url_for("dashboard"))

    @app.route("/notes/<int:note_id>/delete", methods=["POST"])
    @login_required
    def delete_note(note_id):
        db = get_db()
        with db:
            db.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, session["user_id"]))
        flash("Note deleted.", "success")
        return redirect(url_for("dashboard"))

    def _same_site(url):
        return bool(url) and url.startswith(request.host_url)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")  # never enable debug on a public server
