#!/usr/bin/env bash
set -euo pipefail

IMAGE_TAG="audittrace-harbor-b4:1.0.0"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "${ROOT}/reports"

echo "=== 1. Docker build ==="
docker build -t "${IMAGE_TAG}" "${ROOT}/environment" 2>&1 | tee "${ROOT}/reports/docker_build.log"

echo "=== 2. Baseline (empty submit) inside Docker (expect FAIL, reward=0) ==="
set +e
docker run --rm --network none \
  -v "${ROOT}/tests:/tests:ro" \
  "${IMAGE_TAG}" \
  bash -c 'bash /tests/test.sh; rc=$?; echo "REWARD=$(cat /logs/verifier/reward.txt)"; exit $rc' \
  > "${ROOT}/reports/baseline_fail.log" 2>&1
BASE_RC=$?
set -e
tail -n 15 "${ROOT}/reports/baseline_fail.log"
if [ "${BASE_RC}" -eq 0 ]; then
  echo "[FAIL] Baseline unexpectedly passed!" >&2
  exit 1
fi
grep -q "REWARD=0" "${ROOT}/reports/baseline_fail.log"
echo "[PASS] Baseline failed as expected inside offline Docker container (REWARD=0, exit=${BASE_RC})."

echo "=== 3. Reference solution (solve.sh) inside Docker (expect PASS, reward=1) ==="
docker run --rm --network none \
  -v "${ROOT}/solution:/solution:ro" \
  -v "${ROOT}/tests:/tests:ro" \
  "${IMAGE_TAG}" \
  bash -c 'bash /solution/solve.sh && bash /tests/test.sh; rc=$?; echo "REWARD=$(cat /logs/verifier/reward.txt)"; exit $rc' \
  2>&1 | tee "${ROOT}/reports/reference_pass.log"
grep -q "REWARD=1" "${ROOT}/reports/reference_pass.log"
echo "[PASS] Reference solution passed inside offline Docker container (REWARD=1)."
