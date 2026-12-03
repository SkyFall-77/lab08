# Лабораторная №8 — DAST: OWASP ZAP

Учебный Flask-стенд для исследования XSS, SQLi, контроля доступа, cookies и HTTP-заголовков.
Текущая версия содержит исправления. Задание: https://course.geminishkv.tech/labs/basic/lab08/

## Запуск

Нужны Docker Compose, Python 3 и GitHub CLI для публикации отчёта.
Перед первым запуском создайте локальные настройки (существующий файл сохраняется):

```bash
python3 - <<'PY'
from pathlib import Path
import os, secrets
p = Path('.env.lab08.local')
if not p.exists():
    values = {'APP_SECRET_KEY': secrets.token_urlsafe(48),
              'APP_ADMIN_PASSWORD': secrets.token_urlsafe(24),
              'APP_USER_PASSWORD': secrets.token_urlsafe(24),
              'APP_COOKIE_SECURE': '0'}
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(''.join(k + '=' + v + '\n' for k, v in values.items()))
PY
sudo docker compose up -d --build
curl -i http://localhost:8088
```

Учётные записи: `admin`, `user`. Случайные пароли находятся только в локальном
`.env.lab08.local`, исключённом из Git. В БД используются scrypt-хеши.
Cookie `role` не используется для предоставления доступа: роль читается из БД по
user_id подписанной сессии. POST-формы защищены CSRF-токенами.

## Сканирование

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install odfpy==1.4.1 openpyxl==3.1.2
export TARGET_URL=http://localhost:8088
export ZAP_IMAGE=ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
sudo env TARGET_URL="$TARGET_URL" ZAP_IMAGE="$ZAP_IMAGE" bash dast/zap_scan.sh
sudo chown -R "$(id -u):$(id -g)" dast/reports
```

Baseline выполняет обход и пассивный анализ. Он не подтверждает отсутствие всех
уязвимостей; ручные проверки и сравнение результатов описаны в отчёте.

## Результаты

| Уровень | До | После |
| --- | ---: | ---: |
| High | 0 | 0 |
| Medium | 3 | 0 |
| Low | 8 | 0 |
| Informational | 5 | 4 |

Отчёты HTML/JSON/XML/ODT/XLSX: `dast/reports/`, прогоны
`20261203_151747` и `20261203_154647`. Отдельно выполнены 38 HTTP-проверок.
Оставшиеся информационные сигналы относятся к входу, сессии, username в URL
и запрету кэширования; они требуют оценки контекста, а не механического удаления.

Итоговый отчёт: https://gist.github.com/SkyFall-77/0d979356e84980a05407d5d66a686f03.

## Остановка

```bash
sudo docker compose down
deactivate
```

Стенд привязан к `127.0.0.1:8088`. Для текущего локального HTTP Secure отключён;
для HTTPS предусмотрено `APP_COOKIE_SECURE=1`. Ключи и пароли не публикуются.

Исходные материалы курса: geminishkv/course_labs. Автор выполнения: Никита Акиньшин.
