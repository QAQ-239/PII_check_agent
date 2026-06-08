#!/usr/bin/env bash
set -Eeuo pipefail

# Personal Check 一键部署/运行脚本
# 默认使用项目内置环境 env，在项目根目录后台启动 FastAPI。
# 可覆盖变量示例：PORT=18080 ENV_DIR=/path/to/env ./deploy.sh restart

APP_NAME="person_check"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_DIR="${ENV_DIR:-$PROJECT_DIR/env}"
CONDA_ENV="${CONDA_ENV:-check_py310}"
CONDA_SH="${CONDA_SH:-/home/Newdisk2/aofanyu/anaconda3/etc/profile.d/conda.sh}"
HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-18080}"
WORKERS="${WORKERS:-1}"
LOG_DIR="${LOG_DIR:-$PROJECT_DIR/logs}"
PID_FILE="${PID_FILE:-$LOG_DIR/${APP_NAME}.pid}"
APP_MODULE="${APP_MODULE:-app.main:app}"
PYTHONPATH="${PYTHONPATH:-$PROJECT_DIR}"
PII_LLM_PRELOAD="${PII_LLM_PRELOAD:-0}"
PII_LLM_MODEL_PATH="${PII_LLM_MODEL_PATH:-$PROJECT_DIR/model}"
PADDLE_OCR_MODEL_ROOT="${PADDLE_OCR_MODEL_ROOT:-}"

if [[ -z "$PADDLE_OCR_MODEL_ROOT" ]]; then
  for candidate in "$PROJECT_DIR"/model_ocr_*; do
    [[ -d "$candidate" ]] && PADDLE_OCR_MODEL_ROOT="$candidate"
  done
fi

PADDLE_OCR_DET_MODEL_DIR="${PADDLE_OCR_DET_MODEL_DIR:-${PADDLE_OCR_MODEL_ROOT:+$PADDLE_OCR_MODEL_ROOT/PP-OCRv5_server_det_infer}}"
PADDLE_OCR_REC_MODEL_DIR="${PADDLE_OCR_REC_MODEL_DIR:-${PADDLE_OCR_MODEL_ROOT:+$PADDLE_OCR_MODEL_ROOT/PP-OCRv5_server_rec_infer}}"
PADDLE_PDX_DISABLE_MODEL_SOURCE_CHECK="${PADDLE_PDX_DISABLE_MODEL_SOURCE_CHECK:-True}"

mkdir -p "$LOG_DIR" "$PROJECT_DIR/outputs" "$PROJECT_DIR/uploads"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

activate_env() {
  # 优先使用项目内置环境：/data1/BigPlatform/person_check/env。
  set +u
  if [[ -f "$ENV_DIR/bin/activate" ]]; then
    # shellcheck disable=SC1091
    source "$ENV_DIR/bin/activate"
  elif [[ -f "$CONDA_SH" ]]; then
    # shellcheck disable=SC1090
    source "$CONDA_SH"
    conda activate "$CONDA_ENV"
  elif command -v conda >/dev/null 2>&1; then
    eval "$(conda shell.bash hook)"
    conda activate "$CONDA_ENV"
  else
    set -u
    err "找不到可用环境。请设置 ENV_DIR=/path/to/env 或 CONDA_SH=/path/to/conda.sh。"
    exit 1
  fi
  set -u
}

is_running() {
  [[ -f "$PID_FILE" ]] || return 1
  local pid
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  [[ -n "$pid" ]] || return 1
  kill -0 "$pid" >/dev/null 2>&1
}

start() {
  cd "$PROJECT_DIR"
  if is_running; then
    info "服务已运行，PID=$(cat "$PID_FILE")，端口=$PORT"
    return 0
  fi

  activate_env
  command -v uvicorn >/dev/null 2>&1 || { err "当前环境缺少 uvicorn，请确认环境 $ENV_DIR 已安装 requirements.txt。"; exit 1; }

  export PYTHONPATH PII_LLM_PRELOAD PII_LLM_MODEL_PATH
  export PADDLE_OCR_MODEL_ROOT PADDLE_OCR_DET_MODEL_DIR PADDLE_OCR_REC_MODEL_DIR
  export PADDLE_PDX_DISABLE_MODEL_SOURCE_CHECK
  local log_file="$LOG_DIR/${APP_NAME}.log"
  info "启动 $APP_NAME: $APP_MODULE --host $HOST --port $PORT"
  info "项目目录: $PROJECT_DIR"
  info "环境目录: $ENV_DIR"
  info "大模型路径: $PII_LLM_MODEL_PATH"
  info "OCR 模型路径: ${PADDLE_OCR_MODEL_ROOT:-未配置}"
  info "日志文件: $log_file"

  nohup uvicorn "$APP_MODULE" \
    --host "$HOST" \
    --port "$PORT" \
    --workers "$WORKERS" \
    >> "$log_file" 2>&1 &

  echo $! > "$PID_FILE"
  sleep 1
  if is_running; then
    info "启动成功，PID=$(cat "$PID_FILE")"
  else
    err "启动失败，请查看日志：$log_file"
    tail -n 80 "$log_file" || true
    exit 1
  fi
}

stop() {
  if ! is_running; then
    warn "服务未运行。"
    rm -f "$PID_FILE"
    return 0
  fi
  local pid
  pid="$(cat "$PID_FILE")"
  info "停止服务 PID=$pid"
  kill "$pid" >/dev/null 2>&1 || true
  for _ in {1..20}; do
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      rm -f "$PID_FILE"
      info "已停止。"
      return 0
    fi
    sleep 0.5
  done
  warn "优雅停止超时，强制结束 PID=$pid"
  kill -9 "$pid" >/dev/null 2>&1 || true
  rm -f "$PID_FILE"
}

status() {
  if is_running; then
    info "运行中：PID=$(cat "$PID_FILE")，URL=http://$HOST:$PORT/"
  else
    warn "未运行。"
    return 1
  fi
}

health() {
  local url="http://127.0.0.1:${PORT}/health"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS "$url" && printf '\n'
  else
    warn "系统未安装 curl，无法请求 $url"
    status
  fi
}

logs() {
  local log_file="$LOG_DIR/${APP_NAME}.log"
  touch "$log_file"
  tail -n "${TAIL_LINES:-120}" -f "$log_file"
}

check() {
  cd "$PROJECT_DIR"
  activate_env
  info "Python: $(python -V 2>&1)"
  info "环境目录: $ENV_DIR"
  info "大模型路径: $PII_LLM_MODEL_PATH"
  python -m py_compile app/main.py app/models.py app/history.py app/rule_ingest.py
  info "基础编译检查通过。"
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  health) health ;;
  logs) logs ;;
  check) check ;;
  *)
    cat <<USAGE
用法：$0 {start|stop|restart|status|health|logs|check}

常用：
  ./deploy.sh check              # 检查环境和核心代码
  ./deploy.sh start              # 后台启动服务
  ./deploy.sh status             # 查看运行状态
  ./deploy.sh health             # 请求 /health
  ./deploy.sh logs               # 查看实时日志
  ./deploy.sh restart            # 重启服务
  ./deploy.sh stop               # 停止服务

可覆盖变量：
  ENV_DIR=/path/to/env           # Python/conda 环境目录，默认项目下 env
  CONDA_ENV=check_py310          # 备用 conda 环境名
  CONDA_SH=/path/to/conda.sh     # 备用 conda 初始化脚本
  HOST=0.0.0.0 PORT=18080        # 监听地址和端口
  PII_LLM_PRELOAD=1              # 启动时预热 LLM，默认 0
USAGE
    exit 2
    ;;
esac
