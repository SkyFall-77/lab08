#!/usr/bin/env python3
"""Проверить реальные HTTP-ответы исправленного локального стенда."""

import argparse
from datetime import datetime, timezone
from html import escape, unescape
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, base):
        self.base = base
        self.cookies = CookieJar()
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPCookieProcessor(self.cookies))

    def request(self, path, data=None, cookie=None):
        headers = {}
        if cookie is not None:
            headers["Cookie"] = cookie
        req = Request(self.base + path, headers=headers,
                      data=urlencode(data).encode() if data is not None else None)
        try:
            response = self.opener.open(req, timeout=15)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, response.headers, response.read(1024 * 1024).decode("utf-8", "replace")

    def token(self):
        status, headers, body = self.request("/login")
        found = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
        if status != 200 or not found:
            raise RuntimeError("Форма входа не содержит CSRF-токен; проверьте, что запущен исправленный образ.")
        return unescape(found.group(1))

    def login(self, username, password):
        before = self.token()
        response = self.request("/login", {"username": username, "password": password, "csrf_token": before})
        return before, response


def load_credentials(path):
    values = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    for key in ("APP_ADMIN_PASSWORD", "APP_USER_PASSWORD"):
        if not values.get(key):
            raise RuntimeError(f"Не задана {key} в локальном env-файле.")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=os.environ.get("TARGET_URL", "http://localhost:8088"))
    args = parser.parse_args()
    base = args.url.rstrip("/")
    parsed = urlsplit(base)
    if (parsed.scheme not in {"http", "https"} or parsed.hostname not in
            {"localhost", "127.0.0.1", "::1"} or parsed.username or parsed.password):
        raise SystemExit("Разрешён только URL локального учебного стенда.")
    root = Path.cwd()
    evidence = root / "evidence"
    evidence.mkdir(exist_ok=True)
    results = []

    def check(name, condition, detail):
        results.append({"name": name, "passed": bool(condition), "detail": detail})
        print(f"{'PASS' if condition else 'FAIL'}: {name} | {detail}")

    try:
        credentials = load_credentials(root / ".env.lab08.local")
        anonymous = Client(base)
        status, headers, body = anonymous.request("/")
        check("Главная страница", status == 200 and "Учебное приложение после исправлений" in body,
              f"HTTP {status}")
        header_values = {
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "no-store",
        }
        for path in ("/", "/echo?msg=Hello", "/search?username=admin", "/login", "/profile",
                     "/admin", "/files/", "/files/secret.txt", "/not-found-lab08"):
            status, received, body = anonymous.request(path)
            good = all(received.get(key) == value for key, value in header_values.items())
            good = good and "frame-ancestors 'none'" in received.get("Content-Security-Policy", "")
            good = good and "script-src 'none'" in received.get("Content-Security-Policy", "")
            good = good and "camera=()" in received.get("Permissions-Policy", "")
            good = good and not re.search(r"Werkzeug/|Python/", received.get("Server", ""))
            check(f"Заголовки {path}", good, f"HTTP {status}; CSP/защитные заголовки; без версий Server")
        cookies = headers.get_all("Set-Cookie") or []
        session_cookie = next((value for value in cookies if value.startswith("session=")), "")
        check("Флаги session cookie", "httponly" in session_cookie.lower() and
              "samesite=lax" in session_cookie.lower(), "HttpOnly; SameSite=Lax; значение скрыто")

        for payload in ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>"):
            status, received, body = anonymous.request("/echo?" + urlencode({"msg": payload}))
            check("Экранирование XSS: " + payload.split(">")[0] + ">",
                  status == 200 and payload not in body and escape(payload, quote=False) in body,
                  f"HTTP {status}; разметка отображается как текст")
        status, received, body = anonymous.request("/echo?" + urlencode({"msg": "{{7*7}}"}))
        check("Ввод не выполняется как Jinja-шаблон", status == 200 and "{{7*7}}" in body,
              f"HTTP {status}; выражение осталось текстом")
        status, received, body = anonymous.request("/search?username=admin")
        check("Обычный поиск сохранён", status == 200 and len(re.findall(r"<li>\s*\d+", body)) == 1,
              f"HTTP {status}; одна запись")
        for payload in ("admin' OR '1'='1", "' UNION SELECT id, username, role FROM users--", "'"):
            status, received, body = anonymous.request("/search?" + urlencode({"username": payload}))
            check("SQLi обрабатывается как значение: " + payload,
                  status == 200 and "Ничего не найдено" in body and "<li>" not in body and
                  "SELECT " not in body and "SQL error" not in body,
                  f"HTTP {status}; нет расширенной выборки и SQL-текста")
        status, received, body = anonymous.request("/login", {"username": "admin", "password": "invalid"})
        check("CSRF-токен обязателен", status == 400, f"HTTP {status}")
        status, received, body = anonymous.request("/login", {"username": "admin", "password": "invalid", "csrf_token": "неверный"})
        check("Поддельный CSRF-токен отклонён", status == 400, f"HTTP {status}")
        _, response = anonymous.login("admin", "wrong-password-lab08")
        check("Неверный пароль отклонён с корректным CSRF", response[0] == 401, f"HTTP {response[0]}")
        _, response = anonymous.login("admin' OR '1'='1' --", "wrong-password-lab08")
        check("SQLi не обходит вход при корректном CSRF", response[0] == 401, f"HTTP {response[0]}")
        status, received, body = Client(base).request("/admin", cookie="role=admin; user=admin")
        check("Подделка role не открывает /admin", status == 403, f"HTTP {status}")
        status, received, body = Client(base).request("/profile", cookie="role=admin; user=admin")
        check("Подделка role не меняет профиль", status == 200 and "Роль: guest" in body,
              f"HTTP {status}; роль guest")
        for path in ("/files/", "/files/secret.txt"):
            status, received, body = Client(base).request(path)
            check("Нет анонимного доступа " + path, status == 403, f"HTTP {status}")

        user = Client(base)
        _, response = user.login("user", credentials["APP_USER_PASSWORD"])
        check("Вход user сохранён", response[0] == 303, f"HTTP {response[0]}")
        status, received, body = user.request("/profile")
        check("Профиль user", status == 200 and "Имя: user" in body and "Роль: user" in body, f"HTTP {status}")
        status, received, body = user.request("/admin", cookie="role=admin; user=admin; " +
                                             "; ".join(f"{cookie.name}={cookie.value}" for cookie in user.cookies))
        check("Обычный user не получает admin подделкой role", status == 403, f"HTTP {status}")
        status, received, body = user.request("/files/secret.txt")
        check("User не читает административный файл", status == 403, f"HTTP {status}")

        administrator = Client(base)
        old_token, response = administrator.login("admin", credentials["APP_ADMIN_PASSWORD"])
        check("Вход admin сохранён", response[0] == 303, f"HTTP {response[0]}")
        new_token = administrator.token()
        check("После входа сессия и CSRF обновлены", old_token != new_token, "CSRF-токен изменился; значения скрыты")
        status, received, body = administrator.request("/admin")
        check("Легитимный admin получает доступ", status == 200 and "Admin panel" in body, f"HTTP {status}")
        status, received, body = administrator.request("/files/")
        check("Листинг отключён и для admin", status == 403, f"HTTP {status}")
        status, received, body = administrator.request("/files/secret.txt")
        check("Файл доступен авторизованному admin как вложение",
              status == 200 and received.get_content_type() == "text/plain" and
              "attachment" in received.get("Content-Disposition", ""),
              f"HTTP {status}; text/plain; attachment; содержимое не выводится")
        status, received, body = administrator.request("/files/..%2fapp.py")
        check("Чтение за пределами каталога запрещено", status == 404, f"HTTP {status}")
        session_value = next((cookie.value for cookie in administrator.cookies if cookie.name == "session"), "")
        prefix, separator, signature = session_value.rpartition(".")
        if separator and signature:
            altered = prefix + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
            status, received, body = Client(base).request("/admin", cookie="session=" + altered)
            check("Подпись session проверяется", status == 403, f"HTTP {status}; изменённая cookie отклонена")
        else:
            check("Подпись session проверяется", False, "Не обнаружена подписанная session cookie")
        status, received, body = administrator.request("/logout", {"csrf_token": new_token})
        status_after, _, _ = administrator.request("/admin")
        check("Выход удаляет сессию из браузера", status == 303 and status_after == 403,
              f"logout HTTP {status}; следующий /admin HTTP {status_after}")
    except (OSError, URLError, ValueError, RuntimeError) as exc:
        check("Выполнение проверки", False, str(exc))

    summary = {"target": base, "checked_at": datetime.now(timezone.utc).isoformat(),
               "passed": sum(item["passed"] for item in results),
               "failed": sum(not item["passed"] for item in results), "checks": results}
    (evidence / "14-manual-summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    report = ["# Пункт 14 — повторные HTTP-проверки", "", f"Цель: `{base}`.", "",
              "| Проверка | Результат | Подтверждение |", "| --- | --- | --- |"]
    for item in results:
        report.append("| " + " | ".join(str(value).replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;") for value in
                      (item["name"], "PASS" if item["passed"] else "FAIL", item["detail"])) + " |")
    report.extend(["", "Проверки анализируют HTTP-ответы. JavaScript в браузере этим скриптом не исполняется.",
                   "Проверены анонимные сценарии, user и admin. Baseline ZAP запускается отдельно.", ""])
    (root / "lab08_http_after.md").write_text("\n".join(report), encoding="utf-8")
    print(f"\nHTTP checks: PASS={summary['passed']} FAIL={summary['failed']}")
    print("Сохранено: evidence/14-manual-summary.json и lab08_http_after.md")
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
