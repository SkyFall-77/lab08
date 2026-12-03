#!/usr/bin/env python3
"""Применить подготовленные исправления к существующему проекту lab08."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    root = Path.cwd()
    package = root / "lab08-step13"
    if not (root / "vulnerable-app/app.py").is_file() or not (package / "fixed").is_dir():
        raise SystemExit("Запустите из ~/appsec/lab08 после распаковки архива.")
    before = root / "evidence/before/zap-report.json"
    if not before.is_file():
        raise SystemExit("Сначала сохраните исходный JSON скриптом пунктов 10–12.")
    expected = "1d38e8711fb5253cc966111b2def27f95b57a37f20415dcbc27f2acf6168def3"
    if digest(before) != expected:
        raise SystemExit("Исходный JSON отличается от присланного результата; исправления не применены.")

    env = root / ".env.lab08.local"
    if not env.exists():
        values = {
            "APP_SECRET_KEY": secrets.token_urlsafe(48),
            "APP_ADMIN_PASSWORD": secrets.token_urlsafe(24),
            "APP_USER_PASSWORD": secrets.token_urlsafe(24),
            "APP_COOKIE_SECURE": "0",
        }
        descriptor = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write("".join(f"{key}={value}\n" for key, value in values.items()))
    values = {}
    for line in env.read_text().splitlines():
        if line.strip() and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    if any(len(values.get(key, "")) < minimum for key, minimum in
           (("APP_SECRET_KEY", 32), ("APP_ADMIN_PASSWORD", 16), ("APP_USER_PASSWORD", 16))):
        raise SystemExit("Проверьте обязательные ключи в .env.lab08.local; значения не выводятся.")
    env.chmod(0o600)

    ignore = root / ".gitignore"
    old_ignore = ignore.read_text() if ignore.exists() else ""
    additions = [pattern for pattern in
                 ("/.env.lab08.local", "/venv/", "**/__pycache__/", "*.pyc", "*.db")
                 if pattern not in old_ignore.splitlines()]
    if additions:
        ignore.write_text(old_ignore.rstrip() + "\n\n# Local lab08 credentials and runtime data\n" +
                          "\n".join(additions) + "\n")

    backup = root / "evidence/before/source"
    changes = []
    for source in sorted((package / "fixed").rglob("*")):
        if not source.is_file():
            continue
        relative = source.relative_to(package / "fixed")
        target = root / relative
        saved = backup / relative
        if target.is_file() and not saved.exists():
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, saved)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        if target.suffix == ".sh":
            target.chmod(0o755)
        changes.append({"path": str(relative), "after_sha256": digest(target),
                        "before_sha256": digest(saved) if saved.is_file() else None})
    manifest = root / "evidence/13-changes.json"
    manifest.write_text(json.dumps({"baseline_sha256": expected, "files": changes},
                                    indent=2, ensure_ascii=False) + "\n")
    print("Пункт 13: исправления применены. Исходный код сохранён в evidence/before/source.")
    print("Новые случайные пароли admin/user и ключ сессии находятся только в .env.lab08.local.")
    print("Этот файл исключён из Git; значения паролей/ключа в отчёт не выводятся.")
    print("База исправленного стенда: secure.db; исходная app.db не перезаписывается.")
    for item in changes:
        print("CHANGED:", item["path"])
    print("Далее: docker compose up -d --build, проверка HTTP и коммит по инструкции.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
