"""Исправленный локальный стенд лабораторной 08."""

from contextlib import closing
from datetime import timedelta
import os
from pathlib import Path
import secrets
import sqlite3

from flask import (
    Flask, abort, g, redirect, render_template_string, request, send_file,
    session, url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler


app = Flask(__name__)
secret_key = os.environ.get("APP_SECRET_KEY", "")
if len(secret_key) < 32:
    raise RuntimeError("APP_SECRET_KEY должна содержать не менее 32 символов")
app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("APP_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=64 * 1024,
    MAX_FORM_MEMORY_SIZE=16 * 1024,
)
DB_PATH = os.environ.get("APP_DB_PATH", "secure.db")
FILES_DIR = Path(os.environ.get("APP_FILES_DIR", str(Path(__file__).parent / "files"))).resolve()


def init_db():
    """Создать учебные записи с хешами, сохраняя существующие записи."""
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, "
            "password_hash TEXT NOT NULL, role TEXT NOT NULL)"
        )
        for username, role, variable in (
            ("admin", "admin", "APP_ADMIN_PASSWORD"),
            ("user", "user", "APP_USER_PASSWORD"),
        ):
            if conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
                continue
            password = os.environ.get(variable, "")
            if len(password) < 16:
                raise RuntimeError(f"Не задана достаточно длинная {variable}")
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password, method="scrypt"), role),
            )
        conn.commit()


def database():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_database(error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def current_user():
    if "current_user" not in g:
        user_id = session.get("user_id")
        g.current_user = (
            database().execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
            if isinstance(user_id, int) else None
        )
    return g.current_user


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
    return session["csrf_token"]


def page(body, **values):
    # body — только константные шаблоны приложения; ввод передаётся параметрами.
    return render_template_string(
        "<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
        "<title>DAST Demo App</title></head><body>" + body + "</body></html>",
        csrf_token=csrf_token(), **values,
    )


@app.before_request
def protect_state_changes():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf_token", "")
        supplied = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not secrets.compare_digest(expected.encode(), supplied.encode()):
            abort(400, description="Некорректный CSRF-токен")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; style-src 'self'; "
        "img-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.errorhandler(HTTPException)
def http_error(error):
    return page(
        "<h1>{{ code }} — {{ name }}</h1><p>{{ message }}</p><a href='/'>На главную</a>",
        code=error.code, name=error.name, message=error.description,
    ), error.code


@app.errorhandler(sqlite3.Error)
def database_error(error):
    # Детали исключения остаются в локальном журнале сервера, а не в HTTP-ответе.
    app.logger.exception("Database operation failed")
    return page("<h1>Внутренняя ошибка</h1><p>Повторите запрос позже.</p>"), 500


@app.route("/")
def index():
    return page(
        """
        <h1>DAST Demo App</h1>
        <p>Учебное приложение после исправлений.</p>
        <ul>
          <li><a href="/echo?msg=Hello">Echo</a></li>
          <li><a href="/search?username=admin">Поиск пользователя</a></li>
          <li><a href="/login">Вход</a></li>
          <li><a href="/profile">Профиль</a></li>
          <li><a href="/admin">Администрирование</a></li>
          <li><a href="/files/">Файлы</a></li>
        </ul>
        """
    )


@app.route("/echo")
def echo():
    return page("<h2>Echo</h2><p>Сообщение: {{ msg }}</p><a href='/'>Назад</a>",
                msg=request.args.get("msg", ""))


@app.route("/search")
def search():
    rows = database().execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (request.args.get("username", ""),),
    ).fetchall()
    return page(
        """
        <h2>Поиск пользователя</h2>
        {% if rows %}<ul>{% for row in rows %}
          <li>{{ row.id }} – {{ row.username }} ({{ row.role }})</li>
        {% endfor %}</ul>{% else %}<p>Ничего не найдено</p>{% endif %}
        <a href="/">Назад</a>
        """, rows=rows,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page(
            """
            <h2>Вход</h2>
            <form method="post" action="/login">
              <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
              <label>Имя: <input type="text" name="username" autocomplete="username" required></label>
              <label>Пароль: <input type="password" name="password" autocomplete="current-password" required></label>
              <button type="submit">Войти</button>
            </form>
            <a href="/">Назад</a>
            """
        )
    row = database().execute(
        "SELECT id, password_hash FROM users WHERE username = ?",
        (request.form.get("username", ""),),
    ).fetchone()
    if not row or not check_password_hash(row["password_hash"], request.form.get("password", "")):
        return page("<h2>Неверные учётные данные</h2><a href='/login'>Повторить вход</a>"), 401
    session.clear()
    session["user_id"] = row["id"]
    csrf_token()
    return redirect(url_for("profile"), code=303)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"), code=303)


@app.route("/profile")
def profile():
    user = current_user()
    return page(
        """
        <h2>Профиль пользователя</h2>
        <p>Имя: {{ username }}</p><p>Роль: {{ role }}</p>
        {% if authenticated %}
          <form method="post" action="/logout">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <button type="submit">Выйти</button>
          </form>
        {% endif %}<a href="/">Назад</a>
        """, username=user["username"] if user else "guest",
        role=user["role"] if user else "guest", authenticated=user is not None,
    )


@app.route("/admin")
def admin():
    user = current_user()
    if user is None or user["role"] != "admin":
        abort(403, description="Требуется роль администратора")
    return page("<h2>Admin panel</h2><p>Доступ предоставлен администратору.</p><a href='/'>Назад</a>")


@app.route("/files/")
@app.route("/files/<path:subpath>")
def files(subpath=""):
    user = current_user()
    if user is None or user["role"] != "admin":
        abort(403, description="Требуется роль администратора")
    if not subpath:
        abort(403, description="Просмотр каталога отключён")
    try:
        target = (FILES_DIR / subpath).resolve()
        target.relative_to(FILES_DIR)
    except (ValueError, OSError, RuntimeError):
        abort(404)
    if not target.is_file():
        abort(404)
    return send_file(target, mimetype="text/plain", as_attachment=True, download_name=target.name)


class AppRequestHandler(WSGIRequestHandler):
    def version_string(self):
        return "AppServer"


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8080, debug=False, use_reloader=False,
            request_handler=AppRequestHandler)
