#!/usr/bin/env bash
set -euo pipefail

export PATH="/root/.opencode/bin:/usr/local/bin:/usr/bin:/bin"
export HOME="/root"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/root/.cache}"
TMP_OPENCODE_DATA="$(mktemp -d /tmp/opencode-check-XXXXXX)"
export XDG_DATA_HOME="$TMP_OPENCODE_DATA"

WORKDIR="$(cd "$(dirname "$0")" && pwd)"
LOGDIR="/var/log/sub2api-check"
LOCKFILE="/run/sub2api-ai-check.lock"
PRIMARY_MODEL="sub2api-local/gpt-6.1-terra"
FALLBACK_MODEL="opencode/hy4-flash-free"

umask 077
mkdir -p "$LOGDIR"
cd "$WORKDIR"

for env_file in "${SUB2API_OPS_ENV:-/etc/sub2api-ops/secrets.env}" "/opt/sub2api-check/.env" "$WORKDIR/.env"; do
  if [[ -f "$env_file" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$env_file"
    set +a
    break
  fi
done

exec 9>"$LOCKFILE"
if ! flock -n 9; then
  echo "[$(date --iso-8601=seconds)] skipped: previous run still active" >> "$LOGDIR/summary.log"
  exit 0
fi

TS="$(date +%Y-%m-%d_%H-%M-%S)"
SNAPSHOT="$LOGDIR/latest_snapshot.json"
REPORT="$LOGDIR/check-$TS.md"
TMP_JSON="$(mktemp)"
TMP_OUT="$(mktemp)"
trap 'rm -rf "$TMP_JSON" "$TMP_OUT" "$TMP_OPENCODE_DATA"' EXIT

if ! python3 "$WORKDIR/collect_status.py" > "$SNAPSHOT"; then
  echo "[$(date --iso-8601=seconds)] ERROR: collect_status.py failed" >> "$LOGDIR/summary.log"
  exit 1
fi

SNAPSHOT_DATA="$(cat "$SNAPSHOT")"
PROMPT="请严格按照已加载的 sub2api-account-proxy-ops 技能中的「每小时只读巡检流程」与安全规范，直接根据以下实时采集 JSON 输出本次巡检报告（不要多余寒暄）：
${SNAPSHOT_DATA}"

extract_md() {
  python3 - "$1" "$2" <<'PYEOF'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
chunks = []
for line in open(src, "r", encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        ev = json.loads(line)
    except Exception:
        continue
    if ev.get("type") == "text":
        txt = (ev.get("part") or {}).get("text")
        if txt:
            chunks.append(txt)
out = "\n".join(chunks).strip()
if not out:
    sys.exit(2)
open(dst, "w", encoding="utf-8").write(out + "\n")
PYEOF
}

MODEL_USED="$PRIMARY_MODEL"
OK=0
if timeout -k 5 60 opencode run --format json --pure --dir "$WORKDIR" -m "$PRIMARY_MODEL" "$PROMPT" </dev/null > "$TMP_JSON" 2>>"$LOGDIR/opencode-runner.log"; then
  if extract_md "$TMP_JSON" "$TMP_OUT"; then
    OK=1
  fi
fi

if [[ "$OK" -eq 0 ]]; then
  MODEL_USED="$FALLBACK_MODEL"
  if timeout -k 5 60 opencode run --format json --pure --dir "$WORKDIR" -m "$FALLBACK_MODEL" --variant minimal "$PROMPT" </dev/null > "$TMP_JSON" 2>>"$LOGDIR/opencode-runner.log"; then
    if extract_md "$TMP_JSON" "$TMP_OUT"; then
      OK=1
    fi
  fi
fi

if [[ "$OK" -eq 0 ]]; then
  MODEL_USED="fallback-raw"
  {
    echo "# Sub2API 巡检报告（AI 调用失败降级保存） - $(date --iso-8601=seconds)"
    echo ""
    echo "- **说明**：OpenCode 主备模型均超时或失败，已保留原始只读采集摘要。"
    echo ""
    echo '```json'
    python3 -m json.tool "$SNAPSHOT" || cat "$SNAPSHOT"
    echo '```'
  } > "$TMP_OUT"
fi

cp "$TMP_OUT" "$REPORT"
cp "$TMP_OUT" "$LOGDIR/latest.md"
chmod 600 "$REPORT" "$LOGDIR/latest.md"

STATUS_LINE="$(grep -m1 -E '总体状态' "$REPORT" | tr -d '\r' || echo '总体状态: 未知')"
echo "[$(date --iso-8601=seconds)] model=$MODEL_USED report=$REPORT | $STATUS_LINE" >> "$LOGDIR/summary.log"
chmod 600 "$LOGDIR/summary.log"

python3 "$WORKDIR/notify.py" >> "$LOGDIR/notify.log" 2>&1 || echo "[$(date --iso-8601=seconds)] qq_notify=error" >> "$LOGDIR/notify.log"
chmod 600 "$LOGDIR/notify.log" 2>/dev/null || true

find "$LOGDIR" -maxdepth 1 -name 'check-*.md' -type f -mtime +14 -delete || true
