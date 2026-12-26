#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.fly/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== 1. Uploading sandbox/server.py + test_sandbox.py to qdesk-sandbox ==="
fly sprites exec -s qdesk-sandbox -- mkdir -p /home/sprite/app
fly sprites file push "$ROOT_DIR/sandbox/server.py" qdesk-sandbox:/home/sprite/app/server.py
fly sprites file push "$ROOT_DIR/sandbox/test_sandbox.py" qdesk-sandbox:/home/sprite/app/test_sandbox.py

echo "=== 2. Running Sandbox unit tests inside qdesk-sandbox ==="
fly sprites exec -s qdesk-sandbox -- sh -c 'cd /home/sprite/app && python3 -m unittest test_sandbox.py -v'

echo "=== 3. Locking qdesk-sandbox internet egress (deny-all network policy) ==="
# Restrictive policy blocks all public internet domains while preserving sprite.internal service mesh
fly sprites network-policy set qdesk-sandbox --yes --file - <<'JSON'
{
  "rules": [
    {
      "domain": "blocked.invalid",
      "action": "allow"
    }
  ]
}
JSON

echo "=== 4. Starting detonate HTTP service on qdesk-sandbox (port 8081) ==="
fly sprites exec -s qdesk-sandbox -- sh -c '
  sprite-env services create detonate --http-port 8081 --restart always -- python3 /home/sprite/app/server.py >/dev/null 2>&1 || true
  sprite-env services restart detonate
  sleep 2
  curl -sf http://127.0.0.1:8081/health
'

echo "=== 5. Taking golden clean checkpoint of qdesk-sandbox ==="
fly sprites checkpoint create -s qdesk-sandbox 2>&1 || true

echo "=== 6. Uploading courier app to qdesk-courier ==="
fly sprites exec -s qdesk-courier -- mkdir -p /home/sprite/app/public
fly sprites file push "$ROOT_DIR/courier/server.mjs" qdesk-courier:/home/sprite/app/server.mjs
fly sprites file push "$ROOT_DIR/courier/demo-files.mjs" qdesk-courier:/home/sprite/app/demo-files.mjs
fly sprites file push "$ROOT_DIR/courier/public/index.html" qdesk-courier:/home/sprite/app/public/index.html
fly sprites file push "$ROOT_DIR/courier/public/styles.css" qdesk-courier:/home/sprite/app/public/styles.css
fly sprites file push "$ROOT_DIR/courier/public/app.js" qdesk-courier:/home/sprite/app/public/app.js

echo "=== 7. Starting http service on qdesk-courier (port 8080) ==="
fly sprites exec -s qdesk-courier -- sh -c '
  sprite-env services create http --http-port 8080 --restart always -- node /home/sprite/app/server.mjs >/dev/null 2>&1 || true
  sprite-env services restart http
  sleep 2
  curl -sf http://127.0.0.1:8080/health
'

echo "=== 8. Verifying live public URL & isolation proof ==="
curl -sf https://qdesk-courier-cakxz.sprites.app/health
echo ""
curl -sf https://qdesk-courier-cakxz.sprites.app/api/proof | head -c 900
echo ""
echo "DEPLOY_OK"
