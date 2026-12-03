#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${TARGET_URL:-http://localhost:8088}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"
REPORT_DIR="${SCRIPT_DIR}/reports"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
PYTHON_BIN="${PROJECT_DIR}/venv/bin/python"
mkdir -p "${REPORT_DIR}" "${PROJECT_DIR}/evidence"

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "[!] Не найден ${PYTHON_BIN}; восстановите venv с зависимостями конвертера."
  exit 3
fi

echo "[*] OWASP ZAP baseline: ${TARGET_URL}"
echo "[i] Image: ${ZAP_IMAGE}"
echo "[i] Report timestamp: ${TIMESTAMP}"
rc=0
docker run --rm --network host --user root \
  -v "${REPORT_DIR}:/zap/wrk:rw" "${ZAP_IMAGE}" \
  zap-baseline.py -t "${TARGET_URL}" \
  -r "zap-report-${TIMESTAMP}.html" \
  -J "zap-report-${TIMESTAMP}.json" \
  -x "zap-report-${TIMESTAMP}.xml" -I || rc=$?

case "${rc}" in
  0|1|2) ;;
  *) echo "[!] Ошибка запуска ZAP, код ${rc}; результат не считается успешным."; exit "${rc}" ;;
esac
JSON_REPORT="${REPORT_DIR}/zap-report-${TIMESTAMP}.json"
for extension in html json xml; do
  if [[ ! -s "${REPORT_DIR}/zap-report-${TIMESTAMP}.${extension}" ]]; then
    echo "[!] Не создан свежий отчёт ${extension}; прежние отчёты не используются."
    exit 3
  fi
done

(
  cd "${REPORT_DIR}"
  "${PYTHON_BIN}" ../convert_reports.py "${TIMESTAMP}"
)
for extension in odt xlsx; do
  if [[ ! -s "${REPORT_DIR}/${extension}/zap-report-${TIMESTAMP}.${extension}" ]]; then
    echo "[!] Конвертер не создал отчёт ${extension}."
    exit 3
  fi
done
printf '%s\n' "${JSON_REPORT}" > "${PROJECT_DIR}/evidence/latest-zap-report.path"
printf '%s\n' "${ZAP_IMAGE}" > "${PROJECT_DIR}/evidence/14-zap-image.log"
echo "[+] Созданы свежие отчёты HTML/JSON/XML/ODT/XLSX."
echo "[i] Baseline exit code: ${rc}; уровни риска сравниваются отдельно по JSON."
exit "${rc}"
