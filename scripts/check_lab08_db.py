"""Выполняется внутри исправленного контейнера; не выводит пароли/хеши."""
import os
import sqlite3
from werkzeug.security import check_password_hash

with sqlite3.connect(os.environ["APP_DB_PATH"]) as connection:
    rows = connection.execute("SELECT username, password_hash FROM users ORDER BY username").fetchall()
    assert {username for username, _ in rows} == {"admin", "user"}, "Ожидаются учебные записи admin/user"
    for username, encoded in rows:
        value = os.environ["APP_" + username.upper() + "_PASSWORD"]
        assert encoded.startswith("scrypt:"), "В базе должен храниться scrypt-хеш"
        assert encoded != value and check_password_hash(encoded, value), "Некорректное хранение пароля"
        print(f"PASS: {username}: password_hash=scrypt; совпадение проверено, значения скрыты")
