#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUNDLE_ROOT="${REPO_ROOT}/dist-bundle"
STAGE_DIR="${BUNDLE_ROOT}/handler-v0.5-linux"
TAR_PATH="${BUNDLE_ROOT}/handler-v0.5-linux.tar.gz"
SKIP_DESKTOP="${SKIP_DESKTOP:-0}"

echo "[1/4] Preparing staging directory: ${STAGE_DIR}"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"

echo "[2/4] Building handler-cli (release)..."
(
  cd "${REPO_ROOT}"
  cargo build --release -p handler-cli
)
cp "${REPO_ROOT}/target/release/handler" "${STAGE_DIR}/handler"
chmod +x "${STAGE_DIR}/handler"

if [ "${SKIP_DESKTOP}" != "1" ] && [ -d "${REPO_ROOT}/apps/handler-desktop" ]; then
  echo "[3/4] Building frontend dist bundle..."
  (
    cd "${REPO_ROOT}/apps/handler-desktop"
    npm run build
  )
  cp -r "${REPO_ROOT}/apps/handler-desktop/dist" "${STAGE_DIR}/desktop-dist"
else
  echo "[3/4] Skipping desktop build (SKIP_DESKTOP=${SKIP_DESKTOP})."
fi

echo "[4/4] Staging config, prompts, skills, weapons and creating archive..."
cp "${REPO_ROOT}/handler.toml" "${STAGE_DIR}/handler.toml"
cp -r "${REPO_ROOT}/prompts" "${STAGE_DIR}/prompts"
mkdir -p "${STAGE_DIR}/skills"
for entry in "${REPO_ROOT}/skills/"*; do
  base="$(basename "${entry}")"
  if [ "${base}" != "cyberstrike" ]; then
    cp -r "${entry}" "${STAGE_DIR}/skills/"
  fi
done
if [ -d "${REPO_ROOT}/weapons" ]; then
  cp -r "${REPO_ROOT}/weapons" "${STAGE_DIR}/weapons"
fi
if [ -d "${REPO_ROOT}/kb" ]; then
  cp -r "${REPO_ROOT}/kb" "${STAGE_DIR}/kb_seed"
fi

cat > "${STAGE_DIR}/README.txt" <<'EOF'
Handler v0.5 Standalone Bundle (Linux / WSL2)
=============================================
1. Headless CLI:   ./handler --help
2. Local Gateway:  ./handler serve --config ./handler.toml (default 127.0.0.1:6520)
3. Second Brain:   ./handler brain list --config ./handler.toml
4. LAN Team Room:  ./handler team host --workspace <WS> --listen 0.0.0.0:6520
EOF

rm -f "${TAR_PATH}"
tar -czf "${TAR_PATH}" -C "${BUNDLE_ROOT}" "handler-v0.5-linux"
echo "Bundle ready: ${TAR_PATH}"
