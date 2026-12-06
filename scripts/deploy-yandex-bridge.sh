#!/bin/bash
# Deploy claude-tunnel-bridge to Yandex Cloud Serverless Containers and save
# the resulting bridge endpoint into CTS's bridges.json.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_SUPPORT="$HOME/Library/Application Support/ClaudeTunnelServer"
BRIDGES_FILE="$APP_SUPPORT/bridges.json"

find_yc() {
	local cand
	for cand in "$HOME/yandex-cloud/bin/yc" /opt/homebrew/bin/yc /usr/local/bin/yc; do
		if [ -x "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	if command -v yc >/dev/null 2>&1; then
		command -v yc
		return 0
	fi
	return 1
}

YC="$(find_yc)" || {
	echo "deploy-yandex-bridge.sh: 'yc' CLI not found (expected in \$HOME/yandex-cloud/bin/yc or PATH)." >&2
	exit 1
}
command -v docker >/dev/null 2>&1 || {
	echo "deploy-yandex-bridge.sh: 'docker' not found in PATH." >&2
	exit 1
}
command -v python3 >/dev/null 2>&1 || {
	echo "deploy-yandex-bridge.sh: 'python3' not found in PATH." >&2
	exit 1
}

FOLDER_ID="${YC_FOLDER_ID:-$("$YC" config get folder-id 2>/dev/null || true)}"
[ -n "$FOLDER_ID" ] || {
	echo "deploy-yandex-bridge.sh: Yandex Cloud folder-id is not configured (run 'yc init' or set YC_FOLDER_ID)." >&2
	exit 1
}

REG_NAME="${YC_REGISTRY_NAME:-ternara-bridge}"
CONTAINER_NAME="${YC_CONTAINER_NAME:-ternara-bridge}"
SA_NAME="${YC_SA_NAME:-ternara-bridge-sa}"

json_field() {
	python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get(sys.argv[1], ""))' "$1"
}

echo "==> checking Yandex Container Registry ($REG_NAME)"
REG_JSON="$("$YC" container registry get --name "$REG_NAME" --format json 2>/dev/null || true)"
if [ -z "$REG_JSON" ]; then
	REG_JSON="$("$YC" container registry create --name "$REG_NAME" --folder-id "$FOLDER_ID" --format json)"
fi
REG_ID="$(printf '%s' "$REG_JSON" | json_field id)"
[ -n "$REG_ID" ] || {
	echo "deploy-yandex-bridge.sh: failed to determine registry id" >&2
	exit 1
}
"$YC" container registry configure-docker >/dev/null

echo "==> checking service account ($SA_NAME)"
SA_ID="${YC_SERVICE_ACCOUNT_ID:-}"
if [ -z "$SA_ID" ]; then
	SA_JSON="$("$YC" iam service-account get --name "$SA_NAME" --format json 2>/dev/null || true)"
	if [ -z "$SA_JSON" ]; then
		SA_JSON="$("$YC" iam service-account create --name "$SA_NAME" --folder-id "$FOLDER_ID" --format json)"
		SA_ID="$(printf '%s' "$SA_JSON" | json_field id)"
		"$YC" resource-manager folder add-access-binding "$FOLDER_ID" \
			--role container-registry.images.puller \
			--subject "serviceAccount:$SA_ID" >/dev/null
	else
		SA_ID="$(printf '%s' "$SA_JSON" | json_field id)"
	fi
fi
[ -n "$SA_ID" ] || {
	echo "deploy-yandex-bridge.sh: failed to determine service account id" >&2
	exit 1
}

echo "==> checking serverless container ($CONTAINER_NAME)"
CONT_JSON="$("$YC" serverless container get --name "$CONTAINER_NAME" --format json 2>/dev/null || true)"
if [ -z "$CONT_JSON" ]; then
	CONT_JSON="$("$YC" serverless container create --name "$CONTAINER_NAME" --folder-id "$FOLDER_ID" --format json)"
fi

BRIDGE_SECRET="$(python3 - "$BRIDGES_FILE" <<'PY'
import json, os, secrets, sys

path = sys.argv[1]
secret = ""
if os.path.exists(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("bridges"), list):
            items = data["bridges"]
        elif isinstance(data, list):
            items = data
        else:
            items = []
        for item in items:
            if isinstance(item, dict):
                s = str(item.get("secret", "")).strip()
                if len(s) >= 8 and not any(ch.isspace() for ch in s):
                    secret = s
                    break
    except Exception:
        pass
if not secret:
    secret = secrets.token_urlsafe(24)
print(secret)
PY
)"

IMAGE="cr.yandex/$REG_ID/$CONTAINER_NAME:v0.14.1"
echo "==> building and pushing $IMAGE"
docker build --platform linux/amd64 -f "$ROOT/deploy/bridge/Dockerfile" -t "$IMAGE" "$ROOT"
docker push "$IMAGE"

echo "==> deploying serverless container revision"
"$YC" serverless container revision deploy \
	--container-name "$CONTAINER_NAME" \
	--image "$IMAGE" \
	--cores 1 \
	--memory 128MB \
	--concurrency 16 \
	--execution-timeout 60s \
	--service-account-id "$SA_ID" \
	--environment "BRIDGE_SECRET=$BRIDGE_SECRET" >/dev/null

"$YC" serverless container allow-unauthenticated-invoke --name "$CONTAINER_NAME" >/dev/null
URL="$("$YC" serverless container get --name "$CONTAINER_NAME" --format json | json_field url | sed 's:/*$::')"
[ -n "$URL" ] || {
	echo "deploy-yandex-bridge.sh: container URL is empty" >&2
	exit 1
}

python3 - "$BRIDGES_FILE" "$URL" "$BRIDGE_SECRET" <<'PY'
import json, os, sys, tempfile

path, url, secret = sys.argv[1], sys.argv[2].rstrip("/"), sys.argv[3]
os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
items = []
if os.path.exists(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, list):
            items = [x for x in raw if isinstance(x, dict)]
    except Exception:
        items = []

entry = {
    "name": "Yandex Cloud",
    "url": url,
    "secret": secret,
    "enabled": True,
}
replaced = False
for i, item in enumerate(items):
    if str(item.get("url", "")).rstrip("/") == url:
        items[i] = entry
        replaced = True
        break
if not replaced:
    items.append(entry)

fd, tmp = tempfile.mkstemp(prefix=".bridges-", dir=os.path.dirname(path))
try:
    os.chmod(tmp, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)
except Exception:
    if os.path.exists(tmp):
        os.unlink(tmp)
    raise
PY

echo "Deployed Yandex Cloud bridge: $URL"
echo "Saved configuration (0600) to: $BRIDGES_FILE"
echo "CTS and connected TernaraTunnel clients will synchronize this bridge automatically."
