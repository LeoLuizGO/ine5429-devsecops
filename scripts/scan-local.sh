#!/usr/bin/env bash
# Roda o mesmo pipeline do CI na máquina local (Linux, WSL ou Git Bash no Windows).
# Uso: scripts/scan-local.sh [--falha-dast]
# Requisitos: Docker em execução e Python com security/requirements-ci.txt instalado.
set -uo pipefail
cd "$(dirname "$0")/.."

GITLEAKS_IMG=ghcr.io/gitleaks/gitleaks:v8.30.1
SEMGREP_IMG=semgrep/semgrep:1.186.0
TRIVY_IMG=aquasec/trivy:0.76.2
ZAP_IMG=ghcr.io/zaproxy/zaproxy:2.17.0
PY=${PYTHON:-python}

# Git Bash: impede a conversão de caminhos (/src -> C:/Program Files/Git/src)
export MSYS_NO_PATHCONV=1
RAIZ=$(pwd -W 2>/dev/null || pwd)

# No Docker Desktop (Windows/macOS) o container não vê o localhost do host.
if [[ "$(uname -s)" == Linux* ]] && ! grep -qi microsoft /proc/version 2>/dev/null; then
  REDE="--network host"; HOST_APP=localhost
else
  REDE=""; HOST_APP=host.docker.internal
fi
PORTA_DAST=8000; [[ "${1:-}" == "--falha-dast" ]] && PORTA_DAST=9999

rm -rf reports && mkdir -p reports && chmod 777 reports
git log -1 --format='%H %s' > reports/commit.txt
printf 'gitleaks: %s\nsemgrep:  %s\ntrivy:    %s\nzap:      %s\n%s\n' \
  "$GITLEAKS_IMG" "$SEMGREP_IMG" "$TRIVY_IMG" "$ZAP_IMG" "$(pip-audit --version)" > reports/ferramentas.txt

echo "== Secret (Gitleaks)"
docker run --rm -v "$RAIZ:/repo" "$GITLEAKS_IMG" git /repo --no-banner --no-color \
  --report-format json --report-path /repo/reports/gitleaks.json 2>&1 | tee reports/gitleaks.log

echo "== SCA (pip-audit)"
pip-audit -r requirements.txt --progress-spinner off --desc on --format json --output reports/pip-audit.json

echo "== SAST (Semgrep)"
docker run --rm -e HOME=/tmp -v "$RAIZ:/src" -w /src "$SEMGREP_IMG" semgrep scan --metrics=off \
  --config p/python --config .semgrep/regras.yml --json --output reports/semgrep.json app/

echo "== IaC (Trivy)"
docker run --rm -e HOME=/tmp -v "$RAIZ:/src" -w /src "$TRIVY_IMG" config --quiet \
  --skip-dirs reports --format json --output reports/trivy-iac.json .

echo "== Subindo a app"
docker compose down -v >/dev/null 2>&1
docker compose up --build -d --wait --wait-timeout 90 || echo "app não subiu"
for i in $(seq 1 30); do curl -fsS localhost:8000/health && break; sleep 2; done; echo
curl -fsS -X POST localhost:8000/notas -H 'Content-Type: application/json' -d '{"titulo":"smoke","corpo":"teste"}'; echo
curl -fsS 'localhost:8000/notas/busca?q=smo'; echo
curl -fsS localhost:8000/openapi.json -o reports/openapi.json

echo "== DAST (ZAP) em http://$HOST_APP:$PORTA_DAST"
docker compose logs --no-color --no-log-prefix app 2>/dev/null | wc -l > reports/dast-inicio.txt
docker run --rm $REDE -v "$RAIZ/reports:/zap/wrk:rw" "$ZAP_IMG" \
  zap-api-scan.py -t "http://$HOST_APP:$PORTA_DAST/openapi.json" -f openapi -J zap.json -r zap.html -I

docker compose logs --no-color app > reports/app-completo.log 2>&1
docker compose logs --no-color --no-log-prefix app 2>/dev/null \
  | tail -n +"$(( $(cat reports/dast-inicio.txt) + 1 ))" > reports/app-access.log

echo "== Security Gate"
"$PY" security/gate.py --policy security/policy.yml --reports reports
status=$?
docker compose down -v >/dev/null 2>&1
exit $status
