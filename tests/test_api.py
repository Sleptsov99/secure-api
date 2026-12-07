import jwt
import pytest

from app import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app({"DATABASE": str(tmp_path / "t.db"), "JWT_SECRET": "test-secret-0123456789abcdef-test-secret", "TESTING": True})
    return app.test_client()


def register(client, u="alice", p="correct-horse-1"):
    return client.post("/auth/register", json={"username": u, "password": p})


def token(client, u="alice", p="correct-horse-1"):
    register(client, u, p)
    return client.post("/auth/login", json={"username": u, "password": p}).get_json()["token"]


def auth(t):
    return {"Authorization": f"Bearer {t}"}


def test_login_ok_returns_jwt(client):
    assert token(client)


def test_login_wrong_password(client):
    register(client)
    r = client.post("/auth/login", json={"username": "alice", "password": "wrong-password"})
    assert r.status_code == 401


def test_login_unknown_user_same_error(client):
    register(client)
    a = client.post("/auth/login", json={"username": "alice", "password": "bad-password-1"})
    b = client.post("/auth/login", json={"username": "nobody", "password": "bad-password-1"})
    assert a.status_code == b.status_code == 401
    assert a.get_json() == b.get_json()


def test_data_without_token_forbidden(client):
    assert client.get("/api/data").status_code == 401


def test_data_with_garbage_token_forbidden(client):
    assert client.get("/api/data", headers=auth("abc.def.ghi")).status_code == 401


def test_data_with_alg_none_token_forbidden(client):
    fake = jwt.encode({"sub": "1", "username": "alice", "exp": 9999999999}, key=None, algorithm="none")
    assert client.get("/api/data", headers=auth(fake)).status_code == 401


def test_data_with_wrong_secret_forbidden(client):
    fake = jwt.encode({"sub": "1", "username": "alice", "exp": 9999999999}, "other-secret-other-secret-other-secret", algorithm="HS256")
    assert client.get("/api/data", headers=auth(fake)).status_code == 401


def test_data_with_expired_token_forbidden(client):
    expired = jwt.encode({"sub": "1", "username": "alice", "exp": 1}, "test-secret-0123456789abcdef-test-secret", algorithm="HS256")
    assert client.get("/api/data", headers=auth(expired)).status_code == 401


def test_data_with_token_ok(client):
    t = token(client)
    r = client.get("/api/data", headers=auth(t))
    assert r.status_code == 200 and r.get_json() == []


def test_password_not_stored_in_plain_text(client, tmp_path):
    register(client, "bob", "plain-password-1")
    import sqlite3
    row = sqlite3.connect(str(tmp_path / "t.db")).execute("SELECT password_hash FROM users WHERE username='bob'").fetchone()
    assert b"plain-password-1" not in row[0]
    assert row[0].startswith(b"$2")  # формат bcrypt


def test_xss_is_escaped(client):
    t = token(client)
    client.post("/api/posts", json={"title": "<script>alert(1)</script>", "body": "<img src=x onerror=alert(1)>"}, headers=auth(t))
    item = client.get("/api/data", headers=auth(t)).get_json()[0]
    assert "<script>" not in item["title"] and "&lt;script&gt;" in item["title"]
    assert "<img" not in item["body"]


def test_sql_injection_in_login_fails(client):
    register(client)
    r = client.post("/auth/login", json={"username": "alice' OR '1'='1", "password": "x' OR '1'='1"})
    assert r.status_code == 401


def test_sql_injection_in_search_returns_nothing_extra(client):
    t = token(client)
    client.post("/api/posts", json={"title": "hello", "body": "world"}, headers=auth(t))
    r = client.get("/api/posts/search", query_string={"q": "' OR '1'='1"}, headers=auth(t))
    assert r.status_code == 200 and r.get_json() == []
    ok = client.get("/api/posts/search", query_string={"q": "hell"}, headers=auth(t))
    assert len(ok.get_json()) == 1


def test_users_table_survives_injection(client):
    t = token(client)
    client.get("/api/posts/search", query_string={"q": "'; DROP TABLE users; --"}, headers=auth(t))
    assert client.post("/auth/login", json={"username": "alice", "password": "correct-horse-1"}).status_code == 200
