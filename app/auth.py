import datetime
import re
from functools import wraps

import bcrypt
import jwt
from flask import Blueprint, current_app, g, jsonify, request

from .db import get_db

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
# Хеш-заглушка: нужен, чтобы время ответа не выдавало, существует ли пользователь
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt())


def create_token(user_id: int, username: str) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "iat": now,
        "exp": now + datetime.timedelta(minutes=current_app.config["JWT_EXPIRES_MINUTES"]),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET"], algorithm="HS256")


def token_required(view):
    """Middleware: проверяет JWT в заголовке Authorization: Bearer <token>."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="Требуется токен авторизации"), 401
        token = header[len("Bearer "):]
        try:
            data = jwt.decode(
                token,
                current_app.config["JWT_SECRET"],
                algorithms=["HS256"],  # алгоритм зафиксирован, подмена на "none" невозможна
                options={"require": ["exp", "sub"]},
            )
        except jwt.ExpiredSignatureError:
            return jsonify(error="Срок действия токена истёк"), 401
        except jwt.InvalidTokenError:
            return jsonify(error="Недействительный токен"), 401
        g.user_id = int(data["sub"])
        g.username = data["username"]
        return view(*args, **kwargs)

    return wrapper


@auth_bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        return jsonify(error="Логин: 3-32 символа, латиница, цифры и _"), 400
    if not isinstance(password, str) or not (8 <= len(password) <= 72):
        return jsonify(error="Пароль: от 8 до 72 символов"), 400
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    db = get_db()
    try:
        # Параметризованный запрос: значения передаются отдельно от SQL
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, pw_hash),
        )
        db.commit()
    except Exception:
        return jsonify(error="Пользователь уже существует"), 409
    return jsonify(message="Пользователь создан"), 201


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="Неверный логин или пароль"), 401
    row = get_db().execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    stored = row["password_hash"] if row else _DUMMY_HASH
    ok = bcrypt.checkpw(password.encode(), stored)
    if not row or not ok:
        # Одинаковый ответ для неверного логина и неверного пароля
        return jsonify(error="Неверный логин или пароль"), 401
    return jsonify(token=create_token(row["id"], row["username"]))
