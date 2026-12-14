#!/usr/bin/env bash
# Skany bezpieczeństwa. Ten sam skrypt działa lokalnie i w GitHub Actions.
# Wymaga Dockera; etap "gate" dodatkowo python3 (>= 3.9) albo Dockera.
#
# Użycie: scripts/scan.sh [etap]
#   sast   Semgrep + Bandit: statyczna analiza kodu źródłowego
#   sca    Trivy fs: podatne zależności, błędy konfiguracji Dockerfile, sekrety
#   dast   buduje obraz, uruchamia aplikację i skanuje ją OWASP ZAP (full scan)
#   gate   security gate: zbiera raporty, kod wyjścia 1 = problemy blokujące
#   all    wszystkie etapy po kolei (domyślnie)
#   clean  usuwa katalog reports/ i pozostałości po DAST
#
# Raporty trafiają do katalogu reports/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORTS="$ROOT/reports"

# Wersje narzędzi przypięte dla powtarzalności wyników (można nadpisać zmiennymi).
SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:1.188.0}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.77.0}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:2.17.1}"
PYTHON_IMAGE="${PYTHON_IMAGE:-python:3.12-slim}"
BANDIT_VERSION="${BANDIT_VERSION:-1.9.4}"

APP_IMAGE="${APP_IMAGE:-devsecops-demo:scan}"
APP_NAME="devsecops-demo-app"
NET_NAME="devsecops-scan-net"
ZAP_MAX_MINUTES="${ZAP_MAX_MINUTES:-10}"

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
err() { printf '\033[1;31m[BŁĄD] %s\033[0m\n' "$*" >&2; }

prepare_reports() {
  mkdir -p "$REPORTS"
  # Kontenery działają jako różni użytkownicy (root, zap uid 1000), więc
  # katalog raportów musi być zapisywalny dla wszystkich (runner CI jest efemeryczny).
  chmod 777 "$REPORTS"
}

sast() {
  prepare_reports
  log "SAST 1/2: Semgrep (p/python, p/flask, p/secrets + reguły własne)"
  docker run --rm -v "$ROOT:/src" -w /src "$SEMGREP_IMAGE" semgrep scan \
    --config p/python --config p/flask --config p/secrets \
    --config security/semgrep-rules.yml \
    --metrics=off --disable-version-check \
    --json-output=reports/semgrep.json \
    --sarif-output=reports/semgrep.sarif

  log "SAST 2/2: Bandit ${BANDIT_VERSION}"
  docker run --rm -v "$ROOT:/src" -w /src "$PYTHON_IMAGE" sh -c "
    pip install -q --root-user-action=ignore --disable-pip-version-check 'bandit[sarif]==${BANDIT_VERSION}' &&
    bandit -r app -q -f json  -o reports/bandit.json  --exit-zero &&
    bandit -r app -q -f sarif -o reports/bandit.sarif --exit-zero &&
    bandit -r app -f screen --exit-zero"
}

sca() {
  prepare_reports
  log "SCA/IaC/Secrets: Trivy fs (zależności, Dockerfile, sekrety)"
  local trivy=(docker run --rm -v "$ROOT:/src" -w /src
    -v devsecops-trivy-cache:/root/.cache/trivy "$TRIVY_IMAGE")
  "${trivy[@]}" fs --quiet \
    --scanners vuln,misconfig,secret \
    --skip-dirs reports --skip-dirs demo --skip-dirs tests --skip-dirs docs \
    --format json --output reports/trivy.json .
  "${trivy[@]}" convert --quiet --format sarif --output reports/trivy.sarif reports/trivy.json
  "${trivy[@]}" convert --quiet --format table reports/trivy.json
}

dast_cleanup() {
  docker rm -f "$APP_NAME" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}

wait_for_app() {
  local _attempt
  for _attempt in $(seq 1 30); do
    if docker exec "$APP_NAME" python -c \
      "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  err "Aplikacja nie odpowiada na /health"
  docker logs "$APP_NAME" || true
  return 1
}

dast() {
  prepare_reports
  log "DAST 1/3: budowanie obrazu aplikacji (${APP_IMAGE})"
  docker build -q -t "$APP_IMAGE" "$ROOT" >/dev/null

  log "DAST 2/3: uruchomienie aplikacji w izolowanej sieci Dockera"
  dast_cleanup
  trap dast_cleanup EXIT
  docker network create "$NET_NAME" >/dev/null
  docker run -d --name "$APP_NAME" --network "$NET_NAME" "$APP_IMAGE" >/dev/null
  wait_for_app

  log "DAST 3/3: OWASP ZAP full scan (spider + skan aktywny, limit ${ZAP_MAX_MINUTES} min)"
  cp "$ROOT/security/zap-rules.tsv" "$REPORTS/zap-rules.tsv"
  rm -f "$REPORTS"/zap.json "$REPORTS"/zap.html "$REPORTS"/zap.md
  local rc=0
  docker run --rm --network "$NET_NAME" -v "$REPORTS:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-full-scan.py -t "http://${APP_NAME}:8000" \
      -c zap-rules.tsv -I -m 2 -T 10 \
      -z "-config scanner.maxScanDurationInMins=${ZAP_MAX_MINUTES} -config scanner.maxRuleDurationInMins=3" \
      -r zap.html -J zap.json -w zap.md || rc=$?
  docker logs "$APP_NAME" >"$REPORTS/app.log" 2>&1 || true

  # Kody ZAP: 0 OK, 1 FAIL, 2 WARN, 3 błąd skanera. O blokadzie decyduje security gate.
  if [ "$rc" -ge 3 ] || [ ! -s "$REPORTS/zap.json" ]; then
    err "Skan ZAP nie zakończył się poprawnie (kod $rc)"
    return 1
  fi
}

gate() {
  log "Security gate"
  local args=(--reports "$REPORTS" --policy "$ROOT/security/policy.json")
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
    python3 "$ROOT/scripts/security_gate.py" "${args[@]}"
  else
    docker run --rm -v "$ROOT:/src" -w /src "$PYTHON_IMAGE" \
      python scripts/security_gate.py --reports reports --policy security/policy.json
  fi
}

all() {
  local stage
  for stage in sast sca dast; do
    # Błąd jednego skanera nie przerywa pozostałych; brak raportu
    # i tak zablokuje pipeline na etapie gate (zasada fail-closed).
    bash "$ROOT/scripts/scan.sh" "$stage" || err "Etap $stage zakończył się błędem"
  done
  gate
}

clean() {
  dast_cleanup
  rm -rf "$REPORTS"
  echo "Usunięto $REPORTS"
}

case "${1:-all}" in
  sast | sca | dast | gate | all | clean) "${1:-all}" ;;
  -h | --help) sed -n '2,14p' "$0" ;;
  *)
    err "Nieznany etap: $1"
    sed -n '2,14p' "$0"
    exit 2
    ;;
esac
