#!/usr/bin/env python3
"""Пункты 10–12 лабораторной 08; только стандартная библиотека Python.

Запуск из ~/appsec/lab08:
    python3 scripts/lab08_steps10_12.py

Не изменяет приложение, Docker, конфигурацию ZAP, Git или прежние отчёты.
"""

import argparse
from collections import Counter
import hashlib
from html import escape
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler


LEVELS = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
ORDER = ("High", "Medium", "Low", "Informational")
SOURCE_FILES = (
    "vulnerable-app/app.py", "vulnerable-app/Dockerfile",
    "vulnerable-app/requirements.txt", "docker-compose.yml",
    "compose.yml", "compose.yaml", "docker-compose.yaml",
    "dast/zap_scan.sh", "dast/zap-baseline.conf",
)

# Эти пояснения дополняют description/solution из фактического JSON.
NOTES = {
    "10010": (
        "Cookie доступна JavaScript. При XSS это может облегчить кражу сессии; "
        "отсутствие HttpOnly само по себе не доказывает наличие XSS.",
        "Установить HttpOnly для сессионных cookies; отдельно исправить XSS.",
    ),
    "10020": (
        "Отсутствует защита от встраивания страницы во фрейм чужого сайта. "
        "Это создаёт условия для clickjacking при наличии значимых действий.",
        "Добавить X-Frame-Options: DENY и CSP frame-ancestors 'none'.",
    ),
    "10021": (
        "Нет явного запрета MIME sniffing: браузер может интерпретировать "
        "содержимое иначе, чем указано в Content-Type.",
        "Добавить X-Content-Type-Options: nosniff и корректные Content-Type.",
    ),
    "10024": (
        "ZAP отметил потенциально чувствительный параметр URL. "
        "URL может попадать в историю, журналы и Referer. username=admin "
        "сам по себе не подтверждает утечку пароля: нужна оценка значения и контекста.",
        "Не передавать пароли и токены в URL; для имени пользователя оценить "
        "требования конфиденциальности. Выбор POST сам по себе не заменяет HTTPS.",
    ),
    "10036": (
        "Заголовок Server раскрывает версии серверного ПО. Это облегчает "
        "идентификацию стека, но не подтверждает эксплуатируемую CVE.",
        "Убрать версии из Server на уровне сервера приложения или reverse proxy; "
        "обновлять зависимости. Проверить итоговый ответ curl, включая ошибки.",
    ),
    "10038": (
        "Нет Content-Security-Policy, ограничивающей загрузку и выполнение "
        "содержимого. Ослаблена дополнительная защита от XSS и внедрения ресурсов.",
        "Задать CSP под реальные ресурсы приложения; исключить unsafe-inline "
        "для скриптов. Исправить экранирование независимо от CSP.",
    ),
    "10049": (
        "Это описание кэшируемости ответа. Non-Storable Content обычно "
        "означает запрет хранения и допустим для персональных данных. "
        "Storable and Cacheable Content требует проверки содержимого и "
        "доступности общим кэшам; не является автоматически уязвимостью.",
        "Для приватных страниц использовать Cache-Control: no-store; "
        "для публичной статики задать осознанную политику кэширования.",
    ),
    "10054": (
        "У cookie не задан SameSite. Браузер может применять собственное "
        "значение по умолчанию; полагаться на него для защиты от CSRF недостаточно.",
        "Явно задать SameSite=Lax либо Strict по сценарию; защищать изменения "
        "состояния CSRF-токенами. SameSite=None требует Secure.",
    ),
    "10063": (
        "Нет явной политики доступа страницы к возможностям браузера. "
        "Это рекомендация по усилению защиты, а не доказанная эксплуатация.",
        "Ограничить неиспользуемые возможности: например, "
        "Permissions-Policy: camera=(), microphone=(), geolocation=().",
    ),
    "10099": (
        "В HTTP-ответе найдены фрагменты SQL. Это раскрывает структуру "
        "запросов и внутреннюю логику. Данная находка CWE-540 сама по себе "
        "не доказывает SQL injection CWE-89.",
        "Удалить SQL и отладочные детали из ответов; отдельно использовать "
        "параметризованные SQL-запросы и проверить прежнюю SQLi вручную.",
    ),
    "10111": (
        "Информационное обнаружение запроса аутентификации. Сам факт "
        "наличия формы входа не является уязвимостью.",
        "Отдельно проверить хранение паролей, SQL, CSRF, HTTPS и сессии; "
        "не удалять необходимую форму ради уменьшения числа alerts.",
    ),
    "10112": (
        "Информационное обнаружение механизма сессий. Сам факт выдачи "
        "сессионной cookie не является уязвимостью.",
        "Проверить подпись/серверное хранение сессии, флаги cookies и "
        "смену идентификатора при входе; не отключать нужные сессии.",
    ),
    "90004": (
        "Не заданы либо некорректны заголовки изоляции COOP/COEP/CORP. "
        "ZAP использует несколько подтипов одного правила. Требования "
        "к изоляции и совместимость ресурсов зависят от приложения.",
        "Оценить Cross-Origin-Opener-Policy: same-origin, "
        "Cross-Origin-Embedder-Policy: require-corp и "
        "Cross-Origin-Resource-Policy: same-origin; проверить работу ресурсов.",
    ),
}


class PlainText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in {"p", "br", "li", "div", "ul", "ol"}:
            self.parts.append(" ")

    def handle_data(self, data):
        self.parts.append(data)


def plain(value):
    parser = PlainText()
    parser.feed(str(value or ""))
    return re.sub(r"\s+", " ", "".join(parser.parts)).strip()


def cell(value):
    return escape(str(value or "—"), quote=False).replace("|", "\\|").replace("\n", " ")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cwe(alert):
    number = str(alert.get("cweid", ""))
    return "CWE-" + number if number.isdigit() and int(number) > 0 else "не указан"


def flatten(data):
    rows = []
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        for alert in site.get("alerts", []):
            rows.append((site.get("@name", ""), alert))
    return rows


def snapshot(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if sha(source) != sha(destination):
            raise SystemExit(
                f"Остановлено: {destination} уже содержит другую версию. "
                "Исходный снимок сохранён; используйте прежний JSON для --report."
            )
    else:
        shutil.copy2(source, destination)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_headers(url):
    # Только прямой запрос на локальный стенд, без прокси и переходов на другие хосты.
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(url, timeout=15) as response:
            return response.status, response.headers
    except HTTPError as response:
        return response.code, response.headers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--report", type=Path)
    parser.add_argument("--url", default=os.environ.get("TARGET_URL", "http://localhost:8088"))
    args = parser.parse_args()
    root = args.root.resolve()
    target = args.url.rstrip("/") + "/"
    parsed = urlsplit(target)
    if (parsed.scheme not in {"http", "https"} or parsed.hostname not in
            {"localhost", "127.0.0.1", "::1"} or parsed.username or parsed.password):
        raise SystemExit("Укажите URL локального учебного стенда, например http://localhost:8088")

    evidence = root / "evidence"
    evidence.mkdir(exist_ok=True)
    pinned = evidence / "before" / "zap-report.json"
    expected = root / "dast/reports/zap-report-20261203_151747.json"
    if args.report:
        source = args.report if args.report.is_absolute() else root / args.report
    elif pinned.exists():
        source = pinned
    elif expected.exists():
        source = expected
    else:
        raise SystemExit("Исходный JSON не найден. Укажите его явно: --report dast/reports/ИМЯ.json")
    if not source.is_file():
        raise SystemExit(f"Не найден JSON: {source}")
    data = json.loads(source.read_text(encoding="utf-8-sig"))
    alerts = flatten(data)
    if not alerts:
        raise SystemExit("JSON не содержит alerts; проверьте, что выбран исходный отчёт до исправлений.")

    snapshot(source, pinned)
    if source.resolve() != pinned.resolve():
        for extension in ("html", "xml"):
            sibling = source.with_suffix("." + extension)
            if sibling.is_file():
                snapshot(sibling, pinned.with_suffix("." + extension))
        for folder, extension in (("odt", "odt"), ("xlsx", "xlsx")):
            sibling = source.parent / folder / (source.stem + "." + extension)
            if sibling.is_file():
                snapshot(sibling, pinned.with_suffix("." + extension))

    counts = Counter(LEVELS.get(str(alert.get("riskcode")), "Unknown") for _, alert in alerts)
    rules = {str(alert.get("pluginid", "")) for _, alert in alerts}
    report = [
        "# Лабораторная №8 — пункты 10–12", "",
        "Источник задания: https://course.geminishkv.tech/labs/basic/lab08/", "",
        "## 10. Анализ отчётов OWASP ZAP", "",
        f"Исходный JSON: `{source.relative_to(root) if source.is_relative_to(root) else source}`.",
        f"Сохранённая копия: `evidence/before/zap-report.json`; SHA-256: `{sha(pinned)}`.", "",
        "Я изучил исходный JSON-отчёт. Ниже одна запись alerts считается одним типом "
        "находки; отдельные instances — места её проявления. Уровни взяты из riskcode.", "",
        "| High | Medium | Low | Informational | Всего типов |", "| --- | --- | --- | --- | --- |",
        "| " + " | ".join(str(counts[level]) for level in ORDER) + f" | {len(alerts)} |", "",
        f"Уникальных pluginid: {len(rules)}. Один pluginid может иметь несколько подтипов, "
        "поэтому итог baseline и число записей JSON могут различаться.", "",
    ]
    summary = [
        "ПУНКТЫ 10–12. ИСХОДНЫЙ ОТЧЁТ", f"JSON: {pinned}",
        "SHA-256: " + sha(pinned),
        "; ".join(f"{level}: {counts[level]}" for level in ORDER),
        f"Типов alerts: {len(alerts)}; уникальных pluginid: {len(rules)}", "",
    ]
    for index, (site, alert) in enumerate(alerts, 1):
        name = alert.get("name") or alert.get("alert") or "Без названия"
        risk = LEVELS.get(str(alert.get("riskcode")), "Unknown")
        plugin = str(alert.get("pluginid", ""))
        instances = alert.get("instances", [])
        if isinstance(instances, dict):
            instances = [instances]
        explanation, solution = NOTES.get(plugin, (
            "Требует ручной оценки по описанию, evidence и затронутому URL.",
            "Проверить и применить рекомендацию solution из JSON в контексте приложения.",
        ))
        report.extend([
            f"### 10.{index}. {name}", "",
            f"- Уровень: **{risk}**; CWE: **{cwe(alert)}**.",
            f"- Правило: `{plugin}`; alertRef: `{alert.get('alertRef', 'не указан')}`.",
            f"- Узел: `{site}`; instances в JSON: {len(instances)}.", "",
            "**Почему это важно.** " + explanation, "",
            "**Мера исправления.** " + solution, "",
            "**Описание ZAP.** " + (plain(alert.get("desc")) or "Не указано."), "",
            "**Рекомендация ZAP.** " + (plain(alert.get("solution")) or "Не указана."), "",
            "| URL | Метод | Параметр | Evidence | Other info |",
            "| --- | --- | --- | --- | --- |",
        ])
        for instance in instances:
            report.append("| " + " | ".join(cell(instance.get(key)) for key in
                          ("uri", "method", "param", "evidence", "otherinfo")) + " |")
        if not instances:
            report.append("| Не указано | — | — | — | — |")
        report.append("")
        summary.append(f"{index}. [{risk}] {name} | {cwe(alert)} | pluginid={plugin}")
        for instance in instances[:2]:
            summary.append("   URL=" + str(instance.get("uri", "")) +
                           " | param=" + str(instance.get("param", "")) +
                           " | evidence=" + plain(instance.get("evidence"))[:220])

    report.extend([
        "## 11. Сравнение ручных и автоматических находок", "",
        "ZAP запускался в режиме baseline: spider обходит страницы, затем пассивные "
        "правила анализируют полученные запросы и ответы. Baseline не подставляет "
        "активные атакующие SQLi/XSS-нагрузки. Наличие PASS или отсутствие High не "
        "доказывает безопасность непроверенных сценариев.", "",
        "В исходном выводе присутствуют находки по заголовкам, cookies, раскрытию SQL "
        "и информационные сигналы. Отсутствие алерта SQLi нельзя заменять алертом "
        "Source Code Disclosure - SQL: это разные проблемы.", "",
        "| Сценарий задания | Что проверяет ручной этап | Что требуется для сравнения |",
        "| --- | --- | --- |",
        "| 4.1 /echo | Возврат неэкранированной разметки; исполнение JS подтверждается браузером | Сопоставить evidence п.4–6 с наличием отдельного алерта CWE-79 |",
        "| 4.2 /search | Изменение выборки при подстановке SQLi | Сопоставить обычный и изменённый ответы; CWE-540 не равна CWE-89 |",
        "| 4.3 /login | Проверка учётных данных, SQL-запросов и хранения паролей | Authentication Request Identified лишь обнаруживает вход; хранение паролей проверяется по коду |",
        "| 4.4 /profile, 4.5 /admin | Влияние подделанного role=admin на доступ | Сравнить статусы/содержимое без cookie и с поддельной cookie; baseline не проверяет бизнес-правила авторизации |",
        "| 4.6 /files/ | Листинг и доступность конфиденциального файла | Доступность файла и обнаружение листинга — разные проверки; отсутствие Directory Browsing не опровергает ручной результат |", "",
        "Результаты ручного этапа в этот скрипт не передавались. Подтверждённые "
        "статусы, фрагменты ответов и вывод о пропущенных уязвимостях необходимо "
        "взять из фактических evidence пунктов 4–6. Новая эксплуатация здесь не запускалась.", "",
        "**Разбор false positive и информационных сообщений.**", "",
        "- Authentication Request Identified и Session Management Response Identified "
        "показывают наличие входа/сессии. Это информационные сигналы, а не автоматически false positive.",
        "- Non-Storable Content может отражать правильный запрет кэширования. "
        "Не нужно разрешать кэширование приватных страниц ради исчезновения сообщения.",
        "- Для Sensitive Information in URL необходимо оценить чувствительность "
        "конкретного username и фактическую утечку. Совпадения по имени параметра недостаточно для окончательного вывода.",
        "- В предоставленном выводе нет достаточных доказательств, чтобы объявить "
        "конкретную находку подтверждённым false positive. Такая отметка требует обоснования по evidence и контексту.", "",
        "Справочники ZAP: https://www.zaproxy.org/docs/docker/baseline-scan/ ; "
        "https://www.zaproxy.org/docs/alerts/90004/ ; "
        "https://www.zaproxy.org/docs/alerts/10049/ ; "
        "https://www.zaproxy.org/docs/alerts/10024/ .", "",
        "## 12. Проверка HTTP-заголовков безопасности", "",
        f"Выполнен GET-запрос к `{target}` без cookies и аутентификации. "
        "Тело не анализируется. Это проверка главной страницы; для остальных "
        "маршрутов и ошибок следует проверить ответы после исправлений.", "",
    ])
    error = None
    header_lines = []
    try:
        status, headers = fetch_headers(target)
        header_lines.append(f"HTTP status: {status}")
        for key, value in headers.items():
            if key.lower() == "set-cookie":
                value = re.sub(r"^([^=;]+)=([^;]*)", r"\1=<значение скрыто>", value)
            header_lines.append(f"{key}: {value}")
        report.extend([f"HTTP status: **{status}**.", "", "```text", *header_lines, "```", "",
                       "| Заголовок | Фактическое значение | Оценка |", "| --- | --- | --- |"])
        checks = (
            ("X-Frame-Options", "Защита от clickjacking; также проверить CSP frame-ancestors."),
            ("X-Content-Type-Options", "Ожидается nosniff и корректный Content-Type."),
            ("Content-Security-Policy", "Ограничение источников; дополнение к исправлению XSS."),
            ("Permissions-Policy", "Ограничение неиспользуемых возможностей браузера."),
            ("Cross-Origin-Opener-Policy", "Изоляция контекстов; применимость зависит от приложения."),
            ("Cross-Origin-Embedder-Policy", "Изоляция ресурсов; проверить совместимость."),
            ("Cross-Origin-Resource-Policy", "Политика использования ресурсов другими origin."),
            ("Cache-Control", "Приватные ответы не должны сохраняться общими кэшами."),
            ("Strict-Transport-Security", "HSTS имеет смысл по HTTPS; на данном HTTP-стенде не является работающим исправлением." if parsed.scheme == "http" else "Проверить корректную HTTPS-политику HSTS."),
        )
        for name, note in checks:
            value = headers.get(name)
            report.append(f"| {name} | {cell(value) if value else 'Отсутствует'} | {cell(note)} |")
        cookies = headers.get_all("Set-Cookie") or []
        report.extend(["", "**Флаги Set-Cookie (значения скрыты).**", ""])
        for cookie in cookies:
            parts = [part.strip() for part in cookie.split(";")]
            cookie_name = parts[0].split("=", 1)[0]
            attributes = {part.split("=", 1)[0].lower(): part.partition("=")[2]
                          for part in parts[1:]}
            report.append(f"- `{cookie_name}`: HttpOnly={'да' if 'httponly' in attributes else 'нет'}; "
                          f"SameSite={attributes.get('samesite', 'не задан')}; "
                          f"Secure={'да' if 'secure' in attributes else 'нет'}.")
        if not cookies:
            report.append("В данном ответе Set-Cookie отсутствует; это не доказывает отсутствие cookies на /login.")
        report.extend(["", "Для локального HTTP-стенда настройку Secure нужно согласовать со способом "
                       "запуска. Для рабочего HTTPS-развёртывания сессионная cookie должна иметь Secure; "
                       "передача паролей требует HTTPS независимо от флагов cookie.", ""])
    except (URLError, OSError, ValueError) as exc:
        error = str(exc)
        header_lines = ["ОШИБКА проверки HTTP: " + error]
        report.extend(["Проверка не выполнена: " + error, "",
                       "Проверьте docker compose ps и доступность локального URL; повторите запуск.", ""])

    report.extend([
        "## Что требуется для завершения", "",
        "Пункты 13–17 ещё не выполнялись этим скриптом: исправить приложение и "
        "сделать коммит, повторить ручные проверки и ZAP, сравнить исходный/новый "
        "JSON, подготовить итоговый gist и завершить работу стенда. Этот файл "
        "является отдельным материалом для отчёта, а не подтверждением сдачи всей лабораторной.", "",
    ])
    output = root / "lab08_points10_12.md"
    output.write_text("\n".join(report) + "\n", encoding="utf-8")
    (evidence / "12-headers-before.log").write_text("\n".join(header_lines) + "\n", encoding="utf-8")
    context = summary + ["", "ПУНКТ 12. ЗАГОЛОВКИ ДО ИСПРАВЛЕНИЙ", *header_lines,
                         "", "КОД И НАСТРОЙКИ ДЛЯ ПУНКТА 13"]
    for relative in SOURCE_FILES:
        path = root / relative
        if path.is_file():
            context.extend(["", f"FILE: {relative}", path.read_text(encoding="utf-8", errors="replace")])
    context.extend(["", "Существующие evidence-файлы ручного этапа:"])
    for path in sorted(evidence.glob("*")):
        if path.is_file() and not path.name.startswith(("10-12-", "12-headers-")):
            context.append(str(path.relative_to(root)))
    context.extend(["", f"Материал для отчёта: {output}",
                    "Пункт 11: добавьте фактические результаты ручного этапа из прежних evidence.",
                    "Приложение и конфигурация сканирования не изменялись."])
    context_path = evidence / "10-12-context.log"
    context_path.write_text("\n".join(context) + "\n", encoding="utf-8")
    print("\n".join(context))
    print(f"\nВывод сохранён: {context_path}")
    return 1 if error else 0


if __name__ == "__main__":
    sys.exit(main())
