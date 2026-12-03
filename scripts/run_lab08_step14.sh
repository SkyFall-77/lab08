#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export TARGET_URL=http://localhost:8088
ZAP_IMAGE="$(cat evidence/07-zap-image.log)"
if [[ ! "${ZAP_IMAGE}" =~ ^ghcr\.io/zaproxy/zaproxy@sha256:[a-f0-9]{64}$ ]]; then
  echo "[!] В evidence/07-zap-image.log ожидается зафиксированный digest образа ZAP."
  exit 1
fi
export ZAP_IMAGE
sudo env TARGET_URL="${TARGET_URL}" ZAP_IMAGE="${ZAP_IMAGE}" \
  bash dast/zap_scan.sh 2>&1 | tee evidence/14-zap-after.log
sudo chown -R "$(id -u):$(id -g)" dast/reports
python3 scripts/compare_lab08_zap.py 2>&1 | tee evidence/14-comparison.log
echo "[+] Пункт 14 завершён. Следующие пункты: 15 — push, 16 — итоговый gist, 17 — остановка и очистка."
