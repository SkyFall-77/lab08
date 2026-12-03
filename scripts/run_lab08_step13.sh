#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p evidence
python3 scripts/apply_lab08_step13.py | tee evidence/13-apply.log
sudo docker compose up -d --build 2>&1 | tee evidence/13-build.log
sudo docker compose ps | tee evidence/13-compose-status.log

python3 - <<'PY'
import time
from urllib.request import build_opener, ProxyHandler
opener = build_opener(ProxyHandler({}))
for attempt in range(30):
    try:
        with opener.open('http://localhost:8088/', timeout=2) as response:
            body = response.read().decode('utf-8', 'replace')
            if response.status == 200 and 'Учебное приложение после исправлений' in body:
                break
    except OSError:
        pass
    time.sleep(1)
else:
    raise SystemExit('Исправленное приложение не запустилось. Проверьте sudo docker compose logs --tail=80.')
PY

export TARGET_URL=http://localhost:8088
python3 scripts/verify_lab08_fixed.py 2>&1 | tee evidence/14-http-after.log
sudo docker compose exec -T vulnerable-app python < scripts/check_lab08_db.py \
  2>&1 | tee evidence/13-password-hashes.log

if git ls-files --error-unmatch -- .env.lab08.local >/dev/null 2>&1; then
  echo "[!] .env.lab08.local отслеживается Git; коммит остановлен."
  exit 1
fi
git check-ignore -q -- .env.lab08.local
paths=(.gitignore docker-compose.yml vulnerable-app/app.py vulnerable-app/Dockerfile
  vulnerable-app/requirements.txt dast/zap_scan.sh scripts/verify_lab08_fixed.py
  scripts/check_lab08_db.py scripts/compare_lab08_zap.py
  scripts/run_lab08_step13.sh scripts/run_lab08_step14.sh)
git add -- "${paths[@]}"
if ! git diff --cached --quiet -- "${paths[@]}"; then
  git -c core.pager=cat diff --cached --stat -- "${paths[@]}"
  git commit -S --only -m "Fix lab08 DAST findings and verify access controls" -- "${paths[@]}"
fi
git log -1 --format='%H%n%s%nSignature status: %G?' | tee evidence/13-commit.log
echo "[+] Пункт 13: исправления собраны, HTTP/БД проверены, коммит записан."
echo "Далее: bash scripts/run_lab08_step14.sh"
