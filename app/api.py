from flask import Blueprint, g, jsonify, request
from markupsafe import escape

from .auth import token_required
from .db import get_db

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _post_to_dict(row):
    # Все пользовательские данные экранируются перед выдачей (защита от XSS)
    return {
        "id": row["id"],
        "title": str(escape(row["title"])),
        "body": str(escape(row["body"])),
        "author": str(escape(row["author"])),
    }


@api_bp.get("/data")
@token_required
def get_data():
    """Список постов. Доступен только аутентифицированным пользователям."""
    rows = get_db().execute(
        "SELECT p.id, p.title, p.body, u.username AS author "
        "FROM posts p JOIN users u ON u.id = p.author_id ORDER BY p.id"
    ).fetchall()
    return jsonify([_post_to_dict(r) for r in rows])


@api_bp.post("/posts")
@token_required
def create_post():
    """Создание поста от имени текущего пользователя."""
    data = request.get_json(silent=True) or {}
    title = data.get("title", "")
    body = data.get("body", "")
    if not isinstance(title, str) or not isinstance(body, str):
        return jsonify(error="Некорректные данные"), 400
    if not (1 <= len(title) <= 100) or not (1 <= len(body) <= 2000):
        return jsonify(error="Заголовок 1-100 символов, текст 1-2000 символов"), 400
    db = get_db()
    cur = db.execute(
        "INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)",
        (g.user_id, title, body),
    )
    db.commit()
    return jsonify(id=cur.lastrowid, message="Пост создан"), 201


@api_bp.get("/posts/search")
@token_required
def search_posts():
    """Поиск по заголовку. Демонстрация защиты от SQL-инъекций."""
    q = request.args.get("q", "")[:100]
    rows = get_db().execute(
        "SELECT p.id, p.title, p.body, u.username AS author "
        "FROM posts p JOIN users u ON u.id = p.author_id "
        "WHERE p.title LIKE ? ESCAPE '\\' ORDER BY p.id",
        ("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",),
    ).fetchall()
    return jsonify([_post_to_dict(r) for r in rows])
