#!/usr/bin/env bash
# dudu-core 重启恢复冒烟脚本：
# 起内核 → 投一封信 → 等它开跑 → 杀内核（SIGKILL）→ 再起内核 → 确认这封信被接管或重试完成。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON_BIN="${DUDU_PYTHON:-/usr/bin/python3}"
TMP_ROOT="$(mktemp -d /private/tmp/dudu-smoke-restart-XXXXXX)"
K1_PID=""
K2_PID=""

cleanup() {
  local rc=$?
  for pid in "$K1_PID" "$K2_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      sleep 0.2
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_ROOT"
  exit "$rc"
}
trap cleanup EXIT

STATE_DIR="$TMP_ROOT/state"
CONFIG_DIR="$TMP_ROOT/config"
KB_DIR="$TMP_ROOT/knowledge"
PROJ_DIR="$TMP_ROOT/projects"
BIN_DIR="$TMP_ROOT/bin"
mkdir -p "$STATE_DIR" "$CONFIG_DIR" "$KB_DIR" "$PROJ_DIR" "$BIN_DIR"

LARK_STORE="$TMP_ROOT/lark_store.json"
echo '{}' > "$LARK_STORE"
STARTED_FLAG="$TMP_ROOT/child_started.json"
CALL_COUNT="$TMP_ROOT/call_count.txt"
echo '0' > "$CALL_COUNT"

cat > "$BIN_DIR/fake_lark" <<EOF
#!$PYTHON_BIN
import json, os, select, sys, time
from pathlib import Path

STORE = Path("$LARK_STORE")
def load():
    try: return json.loads(STORE.read_text(encoding="utf-8"))
    except Exception: return {}
def save(d):
    tmp = STORE.with_name(f"{STORE.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
    tmp.replace(STORE)

args = sys.argv[1:]
if args[:1] == ["--profile"]:
    args = args[2:]
if args[:2] == ["event", "consume"]:
    sys.stderr.write("[event] ready\\n"); sys.stderr.flush()
    while True:
        r, _, _ = select.select([sys.stdin], [], [], 0.1)
        if r and sys.stdin.buffer.peek(1) == b"":
            sys.exit(0)
if args[:1] == ["api"]:
    method, path = args[1], args[2]
    data = None
    for i, a in enumerate(args):
        if a == "--data" and i + 1 < len(args):
            v = args[i + 1]
            data = json.loads(Path(v[1:]).read_text(encoding="utf-8") if v.startswith("@") else v)
    st = load()
    if method == "POST" and path == "/open-apis/im/v1/messages":
        sent = st.setdefault("sent_messages", [])
        mid = f"om_smoke_{len(sent) + 1}"
        sent.append({"message_id": mid, "data": data})
        save(st)
        print(json.dumps({"ok": True, "data": {"message_id": mid}}))
        sys.exit(0)
    print(json.dumps({"ok": True, "data": {"items": [], "has_more": False}}))
    sys.exit(0)
EOF
chmod +x "$BIN_DIR/fake_lark"

cat > "$BIN_DIR/fake_agy" <<EOF
#!$PYTHON_BIN
import json, os, sys, time
from pathlib import Path

cnt_path = Path("$CALL_COUNT")
n = int(cnt_path.read_text().strip()) + 1
cnt_path.write_text(str(n), encoding="utf-8")
Path("$STARTED_FLAG").write_text(json.dumps({"pid": os.getpid(), "call": n}), encoding="utf-8")
time.sleep(1.8)
print(json.dumps({
    "event": "result",
    "result": {
        "status": "SUCCESS",
        "conversation_id": "conv-smoke-restart",
        "response": f"重启恢复验收成功（执行次数：{n}，子进程 PID：{os.getpid()}）",
        "usage": {"input_tokens": 42, "output_tokens": 18}
    }
}, ensure_ascii=False), flush=True)
EOF
chmod +x "$BIN_DIR/fake_agy"

CONFIG_PATH="$CONFIG_DIR/config.json"
cat > "$CONFIG_PATH" <<EOF
{
  "owner": {"open_id": "ou_smoke", "name": "冒烟用户"},
  "feishu": {"profile": "smoke", "dm_chat_id": "oc_smoke", "reconnect_delay": 0.1},
  "paths": {
    "knowledge": "$KB_DIR",
    "projects": "$PROJ_DIR",
    "projects_registry": "$TMP_ROOT/projects_registry",
    "lark_cli": "$BIN_DIR/fake_lark",
    "agy": "$BIN_DIR/fake_agy"
  },
  "board": {"port": 0, "enabled": true},
  "lead": {"name": "主理", "backend": "gemini", "duty": "负责冒烟测试。"}
}
EOF

export DUDU_STATE="$STATE_DIR"
export DUDU_CONFIG="$CONFIG_PATH"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

wait_ipc() {
  for _ in $(seq 1 50); do
    if "$ROOT/bin/dudu" status >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: 内核 IPC 未就绪" >&2
  return 1
}

echo "[1/6] 启动内核 #1..."
"$PYTHON_BIN" -m dudu_core serve >"$TMP_ROOT/k1.log" 2>&1 &
K1_PID=$!
wait_ipc

echo "[2/6] 投递测试信件到主理信箱..."
RUN_OUT="$("$ROOT/bin/dudu" run --to 主理 "重启恢复冒烟验证")"
echo "  $RUN_OUT"

echo "[3/6] 等待信件开跑..."
for _ in $(seq 1 50); do
  if [ -f "$STARTED_FLAG" ]; then
    break
  fi
  sleep 0.05
done
if [ ! -f "$STARTED_FLAG" ]; then
  echo "ERROR: 子进程未在预期时间内启动" >&2
  exit 1
fi
echo "  子进程已启动：$(cat "$STARTED_FLAG")"

echo "[4/6] 强杀内核 #1（kill -9 $K1_PID）模拟进程崩溃..."
kill -9 "$K1_PID" 2>/dev/null || true
wait "$K1_PID" 2>/dev/null || true
K1_PID=""

echo "[5/6] 重新启动内核 #2（应接管存活子进程或按卡住重试）..."
"$PYTHON_BIN" -m dudu_core serve >"$TMP_ROOT/k2.log" 2>&1 &
K2_PID=$!
wait_ipc

echo "[6/6] 等待信件完成并核验结果..."
"$PYTHON_BIN" - <<EOF
import json, sys, time
from pathlib import Path

state = Path("$STATE_DIR")
lark = Path("$LARK_STORE")
deadline = time.monotonic() + 12.0
done_letter = None
sent_msg = None

while time.monotonic() < deadline:
    letters = list((state / "mailbox" / "主理").rglob("*.json"))
    if letters:
        data = json.loads(letters[0].read_text(encoding="utf-8"))
        if data.get("status") == "done":
            done_letter = data
    st = json.loads(lark.read_text(encoding="utf-8"))
    sent = st.get("sent_messages") or []
    if done_letter and sent:
        sent_msg = sent[-1]
        break
    time.sleep(0.1)

if not done_letter or not sent_msg:
    print("ERROR: 重启后信件未完成或未回信", file=sys.stderr)
    sys.exit(1)

content = json.loads(sent_msg["data"]["content"])
reply = (
    ((content.get("zh_cn") or {}).get("content") or [[{}]])[0][0].get("text", "")
    if sent_msg["data"].get("msg_type") == "post"
    else content["text"]
)
mode = "接管原进程直接完成" if len(done_letter.get("runs") or []) == 1 else f"重试完成（共 {len(done_letter.get('runs') or [])} 轮）"
print(f"SMOKE_OK｜信件={done_letter['id']}｜状态={done_letter['status']}｜恢复方式={mode}｜回复={reply}")
EOF
