#!/usr/bin/env python3
"""Сопоставить сохранённый baseline и свежий результат после исправлений."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit


LEVELS = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
ORDER = ("High", "Medium", "Low", "Informational")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_report(path):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]
    if not sites or not all(isinstance(site, dict) for site in sites):
        raise SystemExit(f"Нет корректного site в отчёте: {path}")
    alerts = [alert for site in sites for alert in site.get("alerts", [])]
    if any(str(alert.get("riskcode")) not in LEVELS for alert in alerts):
        raise SystemExit("В отчёте обнаружен неизвестный riskcode; требуется ручная проверка.")
    return sites, alerts


def counts(alerts):
    return Counter(LEVELS[str(alert["riskcode"])] for alert in alerts)


def identity(alert):
    return (str(alert.get("pluginid", "")), str(alert.get("alertRef", "")),
            str(alert.get("name") or alert.get("alert") or "Без названия"))


def md(value):
    return str(value).replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("\n", " ")


def manual_comparison(root, alerts):
    folder = root / "evidence"

    def content(name):
        path = folder / name
        return path.read_text(errors="replace") if path.is_file() else ""

    def verdict(value):
        return "Признак подтверждён содержимым лога" if value else "Требует ручного просмотра исходного лога"

    ordinary = content("04-2-search-normal.log")
    injection = content("04-2-search-sqli.log")
    count_rows = lambda value: len(re.findall(r"<li>\s*\d+\s*[–-]", value))
    cwes = {str(alert.get("cweid", "")) for alert in alerts}
    plugins = {str(alert.get("pluginid", "")) for alert in alerts}
    rows = [
        ("4.1 XSS", "04-1-echo-xss.log", "<script>" in content("04-1-echo-xss.log"),
         "CWE-79 найден" if "79" in cwes else "Отдельного алерта CWE-79 нет",
         "Baseline не подставляет активные XSS-нагрузки; curl подтверждает отражение, исполнение JS — браузер."),
        ("4.2 SQLi", "04-2-search-normal.log; 04-2-search-sqli.log",
         count_rows(injection) > count_rows(ordinary) > 0,
         "CWE-89 найден" if "89" in cwes else "Алерта CWE-89 нет; CWE-540 — раскрытие SQL, а не SQLi",
         "Ручной признак — увеличение выборки по сравнению с обычным запросом; baseline не выполняет активную SQLi."),
        ("4.3 Обход входа", "04-3-login-bypass.log",
         "Добро пожаловать" in content("04-3-login-bypass.log"),
         "Обнаружен запрос аутентификации" if "10111" in plugins else "Запрос аутентификации не отмечен",
         "Обнаружение формы не подтверждает проверку её логики; plaintext-пароли дополнительно видны в исходном коде до исправлений."),
        ("4.4 Подмена роли в профиле", "04-4-profile-forged.log",
         bool(re.search(r"Роль:\s*admin", content("04-4-profile-forged.log"))),
         "Проверка бизнес-логики роли в baseline отсутствует",
         "Пассивный сканер не знает ожидаемую роль пользователя."),
        ("4.5 Обход /admin", "04-5-admin-denied.log; 04-5-admin-forged.log",
         "Admin panel" in content("04-5-admin-forged.log") and
         "Доступ запрещён" in content("04-5-admin-denied.log"),
         "Отдельного алерта обхода авторизации в исходном списке нет",
         "Сравниваются ответы без cookie и с поддельной role=admin."),
        ("4.6 Открытый каталог", "04-6-directory-listing.log; 04-6-secret-file.log",
         bool(re.search(r"<a\s+href=['\"]/files/", content("04-6-directory-listing.log"))),
         "Directory Browsing найден" if "10033" in plugins else "Directory Browsing не сработал",
         "Пользовательская HTML-страница листинга может не соответствовать сигнатуре сканера; доступ к secret.txt проверяется отдельным логом."),
    ]
    text = ["# Пункт 11. Сравнение ручных и автоматических находок", "",
            "Сравнение построено по исходному ZAP JSON и сохранённым логам пунктов 4–6. "
            "Автоматический разбор ищет конкретные признаки; неподтверждённые им строки требуют просмотра логов.", "",
            "| Сценарий | Ручные evidence | Результат разбора | ZAP baseline | Почему результаты различаются |",
            "| --- | --- | --- | --- | --- |"]
    for label, files, positive, automatic, reason in rows:
        text.append("| " + " | ".join(md(value) for value in (label, files, verdict(positive), automatic, reason)) + " |")
    text.extend(["", "ZAP автоматически обнаружил проблемы заголовков/cookies и раскрытие SQL, "
                 "которые перечислены в разборе пункта 10. Уровень High=0 не опровергает "
                 "подтверждённые вручную SQLi, XSS или обход авторизации.", "",
                 "Информационные сообщения о входе, сессии и кэшируемости не следует "
                 "автоматически считать уязвимостями или false positive. Для username=admin "
                 "в URL нужно отдельно оценить чувствительность значения. Подтверждённые "
                 "false positive без такой проверки не заявляются.", ""])
    (root / "lab08_point11.md").write_text("\n".join(text), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--after", type=Path)
    args = parser.parse_args()
    root = Path.cwd()
    evidence = root / "evidence"
    before = evidence / "before/zap-report.json"
    if args.after:
        after = args.after.resolve()
    else:
        pointer = evidence / "latest-zap-report.path"
        if not pointer.is_file():
            raise SystemExit("Нет указателя на новый отчёт; сначала запустите исправленный zap_scan.sh.")
        after = Path(pointer.read_text().strip()).resolve()
    if not before.is_file() or not after.is_file():
        raise SystemExit("Не найден исходный или новый JSON.")
    if after == before.resolve() or sha(after) == sha(before):
        raise SystemExit("Выбран исходный JSON вместо нового отчёта после исправлений.")
    manual = json.loads((evidence / "14-manual-summary.json").read_text())
    if manual.get("failed") != 0 or manual.get("passed", 0) < 30:
        raise SystemExit("Сначала должны пройти повторные HTTP-проверки; проверьте evidence/14-manual-summary.json.")
    if after.stat().st_mtime < (evidence / "14-manual-summary.json").stat().st_mtime:
        raise SystemExit("JSON старше последней ручной проверки. Запустите ZAP после проверки исправленного приложения.")
    image_before = (evidence / "07-zap-image.log").read_text().strip()
    image_after = (evidence / "14-zap-image.log").read_text().strip()
    if image_before != image_after:
        raise SystemExit("Образ ZAP отличается: для сопоставимого повторного прогона используйте прежний digest.")
    before_sites, old_alerts = read_report(before)
    after_sites, new_alerts = read_report(after)
    origin = urlsplit(manual["target"])
    if not any((urlsplit(site.get("@name", "")).scheme, urlsplit(site.get("@name", "")).netloc)
               == (origin.scheme, origin.netloc) for site in after_sites):
        raise SystemExit("Цель нового отчёта не совпадает с проверенным HTTP-стендом.")
    old_counts, new_counts = counts(old_alerts), counts(new_alerts)
    old_keys = {identity(alert) for alert in old_alerts}
    new_keys = {identity(alert) for alert in new_alerts}
    changes = json.loads((evidence / "13-changes.json").read_text())
    for item in changes["files"]:
        if sha(root / item["path"]) != item["after_sha256"]:
            raise SystemExit(f"Файл {item['path']} изменился после применения исправлений; повторите верификацию.")
    lines = ["# Лабораторная №8 — пункты 13–14", "",
             "## 13. Исправление приложения", "",
             "- Ввод /echo передаётся параметром в Jinja с autoescape; ввод не становится исходным шаблоном.",
             "- В /search и /login используются параметры SQLite; SQL-текст и исключения не возвращаются клиенту.",
             "- Пароли хранятся как scrypt-хеши, проверяются check_password_hash. Учебные пароли генерируются локально и не публикуются.",
             "- Подписанная сессия хранит user_id. Роль читается из БД; cookies user/role не участвуют в авторизации.",
             "- Для POST добавлена проверка CSRF, при входе создаётся новая сессия и токен. Logout выполняется через POST.",
             "- Листинг отключён; чтение файла требует admin, выход за каталог и симлинки наружу блокируются. Файлы выдаются как text/plain attachment.",
             "- Добавлены CSP, X-Frame-Options, nosniff, Permissions-Policy, COOP/COEP/CORP, Referrer-Policy и no-store, включая ответы об ошибках.",
             "- Сессионная cookie имеет HttpOnly и SameSite=Lax. Secure выключен только для текущего локального HTTP-стенда; для HTTPS предусмотрен APP_COOKIE_SECURE=1.",
             "- Debug выключен, версии Werkzeug/Python убраны из HTTP Server. Flask/Werkzeug обновлены.",
             "- Убрано подавление всех ошибок ZAP через || true; необходимы свежие отчёты пяти форматов.", "",
             "Изменения и SHA-256: `evidence/13-changes.json`. Исходники до изменений: `evidence/before/source/`.",
             "Результат проверки паролей внутри контейнера: `evidence/13-password-hashes.log`.",
             "Подписанный коммит: `evidence/13-commit.log`.", "",
             "## 14. Повторное сканирование и проверка исправлений", "",
             f"Цель: `{manual['target']}`. HTTP-проверок успешно: **{manual['passed']}**, ошибок: **{manual['failed']}**.",
             "Детали HTTP-проверок: `lab08_http_after.md`, `evidence/14-manual-summary.json`.", "",
             f"Использован один и тот же образ ZAP: `{image_after}`.",
             f"До: `{before.relative_to(root)}`; SHA-256 `{sha(before)}`.",
             f"После: `{after.relative_to(root) if after.is_relative_to(root) else after}`; SHA-256 `{sha(after)}`.", "",
             "| Уровень | До, типов | После, типов | Изменение |", "| --- | --- | --- | --- |"]
    for level in ORDER:
        lines.append(f"| {level} | {old_counts[level]} | {new_counts[level]} | {new_counts[level]-old_counts[level]:+d} |")
    lines.extend([f"| Всего | {len(old_alerts)} | {len(new_alerts)} | {len(new_alerts)-len(old_alerts):+d} |", "",
                  "Подсчёт выполнен по записям alerts, а не числу URL/instances.", "",
                  "### Исчезнувшие типы", ""])
    lines.extend("- " + md(key[2]) for key in sorted(old_keys - new_keys))
    if not old_keys - new_keys:
        lines.append("Исчезнувших типов нет.")
    lines.extend(["", "### Оставшиеся или новые типы", "",
                  "| Alert | Risk | CWE | Пример URL |", "| --- | --- | --- | --- |"])
    for alert in new_alerts:
        instances = alert.get("instances", [])
        if isinstance(instances, dict):
            instances = [instances]
        cwe = str(alert.get("cweid", ""))
        cwe = "CWE-" + cwe if cwe.isdigit() and int(cwe) > 0 else "не указан"
        lines.append("| " + " | ".join(md(value) for value in
                     (identity(alert)[2], LEVELS[str(alert["riskcode"])], cwe,
                      instances[0].get("uri", "—") if instances else "—")) + " |")
    if not new_alerts:
        lines.append("| Нет | — | — | — |")
    good = new_counts["High"] == new_counts["Medium"] == 0
    lines.extend(["", "### Результат", "",
                  "High и Medium в повторном baseline отсутствуют; отдельные ручные HTTP-проверки прежних сценариев прошли."
                  if good else "High/Medium ещё присутствуют. Исправления необходимо продолжить по новому отчёту.", "",
                  "Оставшиеся информационные сигналы следует оценить по контексту. Baseline "
                  "проверяет ответы при обходе; он не доказывает отсутствие всех уязвимостей "
                  "и не выполняет вход от имени user/admin. Эти роли проверены отдельным HTTP-скриптом.", "",
                  "JavaScript не исполнялся HTTP-скриптом; подтверждено экранирование разметки "
                  "и отсутствие превращения ввода в шаблон. На текущем HTTP-стенде HSTS "
                  "не заявляется как работающая защита транспорта.", ""])
    (root / "lab08_points13_14.md").write_text("\n".join(lines), encoding="utf-8")
    manual_comparison(root, old_alerts)
    print("\nСРАВНЕНИЕ ZAP: ДО -> ПОСЛЕ (ТИПЫ ALERTS)")
    for level in ORDER:
        print(f"{level}: {old_counts[level]} -> {new_counts[level]}")
    print(f"Всего: {len(old_alerts)} -> {len(new_alerts)}")
    print(f"HTTP checks: PASS={manual['passed']} FAIL={manual['failed']}")
    print("Сохранено: lab08_points13_14.md; lab08_point11.md")
    print("Пункт 14: " + ("High/Medium отсутствуют" if good else "остались High/Medium; нужен дальнейший разбор"))
    for alert in new_alerts:
        print(f"[{LEVELS[str(alert['riskcode'])]}] {identity(alert)[2]}")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
