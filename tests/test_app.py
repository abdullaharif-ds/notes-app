import re
import sqlite3

import pytest

from app import create_app, load_secret_key


@pytest.fixture
def client(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "t.db"), "SECRET_KEY": "test"})
    return app.test_client()


def token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)


def post(client, path, data=None, page="/login"):
    data = dict(data or {})
    data["_csrf"] = token(client, page)
    return client.post(path, data=data)


def register(client, name="alice", pw="password123"):
    return post(client, "/register", {"username": name, "password": pw, "confirm_password": pw}, "/register")


def login(client, name="alice", pw="password123"):
    return post(client, "/login", {"username": name, "password": pw})


def add_note(client, title="T", content="C"):
    return post(client, "/notes/new", {"title": title, "content": content}, "/notes/new")


def test_register_login_logout(client):
    assert register(client).status_code == 302
    assert login(client).headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200
    assert client.get("/logout").status_code == 405          # logout is POST-only
    post(client, "/logout", page="/dashboard")
    assert client.get("/dashboard").status_code == 302


def test_post_without_csrf_token_is_rejected(client):
    assert client.post("/register", data={"username": "bob", "password": "password123",
                                          "confirm_password": "password123"}).status_code == 400


def test_registration_validation(client):
    for name, pw in [("a", "password123"), ("bad name!", "password123"), ("alice", "short")]:
        assert register(client, name, pw).status_code == 200      # re-rendered with an error, no account
    register(client)
    assert b"already taken" in register(client, "ALICE").data   # case-insensitive duplicates


def test_notes_are_private_between_users(client):
    register(client); login(client); add_note(client, "secret", "alice only")
    post(client, "/logout", page="/dashboard")
    register(client, "bob"); login(client, "bob")
    assert b"secret" not in client.get("/dashboard").data
    assert client.get("/notes/1/edit").status_code == 404
    post(client, "/notes/1/delete", page="/dashboard")
    post(client, "/notes/1/pin", page="/dashboard")
    post(client, "/logout", page="/dashboard")
    login(client)
    assert b"secret" in client.get("/dashboard").data       # untouched


def test_xss_is_escaped(client):
    register(client); login(client)
    add_note(client, "<script>alert(1)</script>", "<img src=x onerror=alert(1)>")
    html = client.get("/dashboard").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_sql_injection_attempts_are_inert(client):
    register(client); login(client); add_note(client, "hello", "world")
    assert client.get("/dashboard?q=' OR 1=1 --").status_code == 200
    assert b"hello" not in client.get("/dashboard?q=%27%20OR%201%3D1%20--").data
    post(client, "/logout", page="/dashboard")
    assert login(client, "alice' OR '1'='1", "x").status_code == 200   # rejected, not logged in


def test_input_limits(client):
    register(client); login(client)
    assert b"100 characters" in add_note(client, "x" * 101, "ok").data
    assert b"5000 characters" in add_note(client, "ok", "x" * 5001).data


def test_login_throttle(client):
    register(client)
    for _ in range(5):
        login(client, "alice", "wrong")
    assert login(client, "alice", "password123").status_code == 429


def test_search_pin_and_pagination(client):
    register(client); login(client)
    for i in range(12):
        add_note(client, f"note{i:02d}", f"body {i}")
    assert b"Page 1 of 2" in client.get("/dashboard").data
    assert b"note00" in client.get("/dashboard?page=2").data
    assert b"note05" in client.get("/dashboard?q=note05").data
    assert b"note06" not in client.get("/dashboard?q=note05").data
    assert client.get("/dashboard?q=100%25").status_code == 200   # LIKE wildcards are escaped
    post(client, "/notes/1/pin", page="/dashboard")
    assert b"pinned" in client.get("/dashboard").data


def test_security_headers_and_error_page(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert client.get("/nope").status_code == 404


def test_throttle_is_shared_between_workers_and_ip_spraying_is_limited(tmp_path):
    db = str(tmp_path / "shared.db")
    cfg = {"TESTING": True, "DATABASE": db, "SECRET_KEY": "test"}
    w1, w2 = create_app(cfg).test_client(), create_app(cfg).test_client()   # two "workers", one database
    register(w1)
    for _ in range(5):
        login(w1, "alice", "wrong")
    assert login(w2, "alice", "password123").status_code == 429            # worker 2 sees worker 1's failures
    for i in range(20):                                                    # password spraying: many usernames, one IP
        login(w2, f"victim{i}", "guess")
    assert login(w2, "brand_new_name", "guess").status_code == 429


def test_successful_login_resets_failures(client):
    register(client)
    for _ in range(4):
        login(client, "alice", "wrong")
    assert login(client).status_code == 302
    post(client, "/logout", page="/dashboard")
    for _ in range(4):
        login(client, "alice", "wrong")
    assert login(client).status_code == 302


def test_oversized_request_is_rejected(client):
    t = token(client, "/register")
    r = client.post("/register", data={"_csrf": t, "username": "a" * 70000, "password": "x", "confirm_password": "x"})
    assert r.status_code == 413


def test_pin_redirect_cannot_leave_the_site(client):
    register(client); login(client); add_note(client)
    t = token(client, "/dashboard")
    r = client.post("/notes/1/pin", data={"_csrf": t}, headers={"Referer": "http://evil.example/steal"})
    assert r.headers["Location"].endswith("/dashboard")
    r = client.post("/notes/1/pin", data={"_csrf": t}, headers={"Referer": "http://localhost.evil.example/"})
    assert r.headers["Location"].endswith("/dashboard")


def test_wrong_csrf_token_rejected_everywhere(client):
    register(client); login(client); add_note(client)
    for path in ("/notes/new", "/notes/1/edit", "/notes/1/delete", "/notes/1/pin", "/logout"):
        assert client.post(path, data={"_csrf": "forged"}).status_code == 400
    assert b"T" in client.get("/dashboard").data           # nothing was deleted


def test_cookie_flags(client):
    cookie = client.get("/login").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_edit_keeps_typed_text_on_error(client):
    register(client); login(client); add_note(client, "orig", "body")
    r = post(client, "/notes/1/edit", {"title": "new title", "content": ""}, "/notes/1/edit")
    assert b"new title" in r.data and b"required" in r.data


def test_secret_key_is_generated_once_and_persisted(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    k1 = load_secret_key(str(tmp_path)); k2 = load_secret_key(str(tmp_path))
    assert k1 == k2 and len(k1) >= 32
    assert (tmp_path / "secret_key").stat().st_mode & 0o077 == 0     # owner-only permissions
    monkeypatch.setenv("SECRET_KEY", "from-env")
    assert load_secret_key(str(tmp_path)) == "from-env"


def test_v1_database_is_upgraded_and_keeps_data(tmp_path):
    path = str(tmp_path / "old.db")
    c = sqlite3.connect(path)
    c.executescript("""CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE notes(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
        content TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
        INSERT INTO users(username, password_hash) VALUES('old','x');
        INSERT INTO notes(user_id, title, content) VALUES(1,'kept','yes');""")
    c.commit(); c.close()
    create_app({"TESTING": True, "DATABASE": path, "SECRET_KEY": "t"})
    row = sqlite3.connect(path).execute("SELECT title, pinned FROM notes").fetchone()
    assert row == ("kept", 0)
