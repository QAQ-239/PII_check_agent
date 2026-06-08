#!/usr/bin/env bash
set -Eeuo pipefail

# Docker MySQL 实验库迁移脚本
# 用途：导出/导入 lab/docker-compose.yml 中的 MySQL 数据库 privacy_lab。
# 原服务器：./migrate_mysql.sh export
# 目标服务器：./migrate_mysql.sh import migrations/privacy_lab_*.sql.gz

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-$PROJECT_DIR/lab/docker-compose.yml}"
SERVICE_NAME="${SERVICE_NAME:-mysql}"
CONTAINER_NAME="${CONTAINER_NAME:-person-check-lab-mysql}"
MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-root123}"
MYSQL_DATABASE="${MYSQL_DATABASE:-privacy_lab}"
MIGRATION_DIR="${MIGRATION_DIR:-$PROJECT_DIR/migrations}"
MYSQL_IMAGE="${MYSQL_IMAGE:-mysql:8.0.34}"
MYSQL_PORT="${MYSQL_PORT:-23306}"

mkdir -p "$MIGRATION_DIR"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

compose() {
  if docker compose version >/dev/null 2>&1; then
    docker compose -f "$COMPOSE_FILE" "$@"
  elif command -v docker-compose >/dev/null 2>&1; then
    docker-compose -f "$COMPOSE_FILE" "$@"
  else
    return 127
  fi
}

run_db_direct() {
  if container_exists; then
    docker start "$CONTAINER_NAME" >/dev/null
    return 0
  fi
  info "未找到 docker compose，使用 docker run 启动 MySQL：$CONTAINER_NAME"
  docker volume create person_check_lab_mysql >/dev/null
  docker run -d \
    --name "$CONTAINER_NAME" \
    -e MYSQL_ROOT_PASSWORD="$MYSQL_ROOT_PASSWORD" \
    -e MYSQL_DATABASE="$MYSQL_DATABASE" \
    -p "$MYSQL_PORT:3306" \
    -v person_check_lab_mysql:/var/lib/mysql \
    "$MYSQL_IMAGE" >/dev/null
}

container_exists() {
  docker ps -a --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"
}

container_running() {
  docker ps --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"
}

wait_mysql() {
  info "等待 MySQL 就绪：$CONTAINER_NAME"
  for _ in {1..60}; do
    if docker exec "$CONTAINER_NAME" mysqladmin ping -h 127.0.0.1 -p"$MYSQL_ROOT_PASSWORD" --silent >/dev/null 2>&1; then
      info "MySQL 已就绪。"
      return 0
    fi
    sleep 2
  done
  err "MySQL 等待超时，请检查：docker logs $CONTAINER_NAME"
  exit 1
}

up_db() {
  if container_running; then
    info "数据库容器已运行：$CONTAINER_NAME"
    wait_mysql
    return 0
  fi
  if compose config >/dev/null 2>&1; then
    info "启动 Docker MySQL：$COMPOSE_FILE"
    compose up -d "$SERVICE_NAME"
  else
    run_db_direct
  fi
  wait_mysql
}

export_db() {
  if ! container_running; then
    warn "容器未运行，先启动数据库。"
    up_db
  fi
  local ts out tmp
  ts="$(date +%Y%m%d_%H%M%S)"
  out="$MIGRATION_DIR/${MYSQL_DATABASE}_${ts}.sql.gz"
  tmp="$MIGRATION_DIR/${MYSQL_DATABASE}_${ts}.sql"
  info "导出数据库 $MYSQL_DATABASE -> $out"
  docker exec "$CONTAINER_NAME" \
    mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" \
    --single-transaction --routines --triggers --databases "$MYSQL_DATABASE" > "$tmp"
  gzip -f "$tmp"
  info "导出完成：$out"
  info "把该文件拷贝到目标服务器同项目 migrations/ 目录后执行："
  info "  ./migrate_mysql.sh import $out"
}

import_db() {
  local src="${1:-}"
  [[ -n "$src" ]] || { err "缺少导入文件。示例：./migrate_mysql.sh import migrations/privacy_lab_xxx.sql.gz"; exit 2; }
  [[ -f "$src" ]] || { err "导入文件不存在：$src"; exit 1; }
  up_db
  info "导入数据库文件：$src"
  if [[ "$src" == *.gz ]]; then
    gzip -dc "$src" | docker exec -i "$CONTAINER_NAME" mysql -uroot -p"$MYSQL_ROOT_PASSWORD"
  else
    docker exec -i "$CONTAINER_NAME" mysql -uroot -p"$MYSQL_ROOT_PASSWORD" < "$src"
  fi
  info "导入完成。"
}

status_db() {
  if container_running; then
    info "数据库容器运行中：$CONTAINER_NAME"
    docker exec "$CONTAINER_NAME" mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -e "SHOW DATABASES;" || true
  elif container_exists; then
    warn "数据库容器存在但未运行：$CONTAINER_NAME"
  else
    warn "数据库容器不存在：$CONTAINER_NAME"
  fi
}

case "${1:-help}" in
  export) export_db ;;
  import) import_db "${2:-}" ;;
  up) up_db ;;
  status) status_db ;;
  *)
    cat <<USAGE
用法：$0 {export|import|up|status}

原服务器导出：
  ./migrate_mysql.sh export

目标服务器导入：
  docker compose -f lab/docker-compose.yml up -d
  ./migrate_mysql.sh import migrations/privacy_lab_YYYYmmdd_HHMMSS.sql.gz

可覆盖变量：
  MYSQL_DATABASE=privacy_lab
  MYSQL_ROOT_PASSWORD=root123
  CONTAINER_NAME=person-check-lab-mysql
  COMPOSE_FILE=lab/docker-compose.yml
USAGE
    ;;
esac
