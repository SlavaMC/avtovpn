#!/usr/bin/env bash
# =============================================================================
#  avtovpn — серверный агент.
#  Загружается клиентом avtovpn по SSH во временный каталог и выполняется от root
#  на Ubuntu 24.04. Вручную запускать не требуется.
#
#  Использование:  avtovpn.sh <действие> [файл-параметров]
#     install | reinstall | uninstall | domain | password | port |
#     restart-panel | reboot | status | ports
#
#  Протокол вывода (читается клиентом):
#     "==> ..."                       — начало шага
#     "    ..."                       — информация
#     "[WARN] ..."                    — предупреждение
#     "[ERROR] ..."                   — ошибка
#     "@@RESULT ключ=значение"         — машиночитаемый результат
#     "@@ERROR"                       — признак ошибки
#     "@@DEBUG-BEGIN" … "@@DEBUG-END" — блок отладочной информации
# =============================================================================
set -Eeuo pipefail
exec </dev/null

readonly AV_DIR=/opt/avtovpn
readonly AV_STATE=$AV_DIR/avtovpn.env
readonly AV_COMPOSE=$AV_DIR/docker-compose.yml
readonly AV_CERT_DIR=$AV_DIR/cert
readonly AV_LOG=/var/log/avtovpn.log
readonly CONTAINER=3xui_app
readonly SERVICE=3xui
readonly IMAGE=ghcr.io/mhsanaei/3x-ui:latest
readonly LE_HOOK=/etc/letsencrypt/renewal-hooks/deploy/avtovpn-3xui.sh
readonly SWAPFILE=/avtovpn.swap
readonly FSTAB=/etc/fstab
readonly SWAP_SYSCTL=/etc/sysctl.d/99-avtovpn-swap.conf
readonly MEMINFO=/proc/meminfo

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
export LC_ALL=C.UTF-8 LANG=C.UTF-8
APT_OPTS=(-y -q -o DPkg::Lock::Timeout=600
          -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

# ------------------------------------------------------------- параметры ----
ACTION=${1:-}
PARAMS_FILE=${2:-}
if [[ -n $PARAMS_FILE ]]; then
  if [[ ! -f $PARAMS_FILE ]]; then
    echo "[ERROR] Файл параметров не найден: $PARAMS_FILE"; exit 2
  fi
  # shellcheck disable=SC1090
  source "$PARAMS_FILE"
  rm -f -- "$PARAMS_FILE"
fi

: "${VERBOSE:=0}" "${SERVER_IP:=}" "${DOMAIN:=}" "${PANEL_PORT:=}" "${PANEL_PORT_AUTO:=0}"
: "${PANEL_PATH:=}" "${PANEL_USER:=}" "${PANEL_PASS:=}" "${LE_EMAIL:=}" "${CONN_SSH_PORT:=22}"
: "${EXTRA_PORTS:=}" "${UPGRADE:=0}" "${SKIP_DNS_CHECK:=0}" "${SELF_SIGNED_FALLBACK:=0}"
: "${KEEP_CERTS:=0}" "${PURGE:=0}" "${FORCE_RENEW:=0}" "${SWAP_MODE:=auto}"
: "${NEW_DOMAIN:=}" "${NEW_EMAIL:=}" "${NEW_PORT:=}" "${NEW_USER:=}" "${NEW_PASS:=}"
: "${PORTS_OP:=list}" "${PORTS_LIST:=}" "${FIREWALL:=0}" "${FW_OP:=}"
CERT_TYPE=${CERT_TYPE:-}
CERT_FILE=${CERT_FILE:-}
KEY_FILE=${KEY_FILE:-}
INSTALLED_AT=${INSTALLED_AT:-}
PANEL_URL=""
CURRENT_STEP="запуск"

# -------------------------------------------------------------- вывод -------
log()    { printf '%s\n' "$*"; printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$AV_LOG"; }
step()   { CURRENT_STEP="$*"; log "==> $*"; }
info()   { log "    $*"; }
warn()   { log "[WARN] $*"; }
result() { printf '@@RESULT %s=%s\n' "$1" "$2"; }

# Ошибка во входных данных/состоянии — без отладочного блока.
die() { log "[ERROR] $*"; echo "@@ERROR"; exit 1; }
# Ошибка выполнения — с отладочной информацией.
fail() { log "[ERROR] $*"; echo "@@ERROR"; diagnostics; exit 1; }

# Выполнить команду, вывод — в журнал (или на экран при VERBOSE=1).
run() {
  printf '+ %s\n' "$*" >>"$AV_LOG"
  if [[ $VERBOSE == 1 ]]; then
    "$@" 2>&1 | tee -a "$AV_LOG"
  else
    "$@" >>"$AV_LOG" 2>&1
  fi
}

# Показать вывод команды пользователю (с отступом) и записать в журнал.
show() { "$@" 2>&1 | sed 's/^/    /' | tee -a "$AV_LOG"; }

retry() {
  local n=$1 i; shift
  for ((i = 1; i <= n; i++)); do
    if "$@"; then return 0; fi
    if ((i < n)); then warn "Не получилось, повтор через 5 с ($i/$n)..."; sleep 5; fi
  done
  return 1
}

diag_section() { printf '\n----- %s -----\n' "$1"; }

diagnostics() {
  trap - ERR
  set +e
  echo "@@DEBUG-BEGIN"
  {
    diag_section "Действие / шаг"
    echo "действие: $ACTION"
    echo "шаг:      $CURRENT_STEP"
    diag_section "Система"
    (. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")
    uname -srm
    uptime
    df -h / 2>/dev/null
    free -m 2>/dev/null
    diag_section "Журнал $AV_LOG (последние 80 строк)"
    tail -n 80 "$AV_LOG" 2>/dev/null
    diag_section "Docker"
    if command -v docker >/dev/null 2>&1; then
      docker version --format 'client {{.Client.Version}} / server {{.Server.Version}}' 2>&1
      echo "служба docker: $(systemctl is-active docker 2>&1)"
      docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' 2>&1
      if container_exists; then
        diag_section "Логи контейнера $CONTAINER (последние 80 строк)"
        docker logs --tail 80 "$CONTAINER" 2>&1
      fi
    else
      echo "docker не установлен"
    fi
    diag_section "Слушающие порты"
    ss -tulpn 2>&1
    diag_section "Firewall (ufw)"
    if command -v ufw >/dev/null 2>&1; then ufw status verbose 2>&1; else echo "ufw не установлен"; fi
    if command -v certbot >/dev/null 2>&1; then
      diag_section "Сертификаты certbot"
      certbot certificates 2>&1 | tail -n 30
      if [[ -f /var/log/letsencrypt/letsencrypt.log ]]; then
        diag_section "letsencrypt.log (последние 40 строк)"
        tail -n 40 /var/log/letsencrypt/letsencrypt.log
      fi
    fi
    if [[ -n $DOMAIN ]]; then
      diag_section "DNS $DOMAIN"
      getent ahosts "$DOMAIN" 2>&1 || echo "не резолвится"
    fi
    diag_section "Состояние avtovpn ($AV_STATE)"
    cat "$AV_STATE" 2>/dev/null || echo "нет файла состояния"
  } 2>&1
  echo "@@DEBUG-END"
}

on_error() {
  local rc=$1 line=$2 cmd=$3
  trap - ERR
  set +e
  log "[ERROR] Шаг «$CURRENT_STEP» завершился с ошибкой (код $rc, строка $line): $cmd"
  echo "@@ERROR"
  diagnostics
  exit "$rc"
}
trap 'on_error $? $LINENO "$BASH_COMMAND"' ERR

# ------------------------------------------------------------- утилиты ------
compose()           { docker compose -f "$AV_COMPOSE" "$@"; }
container_exists()  { docker inspect "$CONTAINER" >/dev/null 2>&1; }
container_running() { [[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" == true ]]; }
port_busy()         { [[ -n "$(ss -Hltn "sport = :$1" 2>/dev/null || true)" ]]; }
ufw_active()        { [[ "$(ufw status 2>/dev/null || true)" == *"Status: active"* ]]; }
panel_url()         { printf 'https://%s:%s%s' "$DOMAIN" "$PANEL_PORT" "$PANEL_PATH"; }

cert_enddate() {
  [[ -n ${1:-} && -f $1 ]] || { printf 'нет сертификата'; return 0; }
  openssl x509 -enddate -noout -in "$1" 2>/dev/null | sed 's/^notAfter=//' || true
}

panel_version() {
  local v
  v=$(docker exec "$CONTAINER" /app/x-ui -v 2>/dev/null | head -n1 || true)
  if [[ -z $v ]]; then
    v=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$IMAGE" 2>/dev/null || true)
    [[ $v == "<no value>" ]] && v=""
  fi
  printf '%s' "${v:-неизвестно}"
}

# Значение из файла состояния без загрузки в текущее окружение.
state_get() {
  [[ -f $AV_STATE ]] || return 0
  ( set +u; source "$AV_STATE" >/dev/null 2>&1 || true; printf '%s' "${!1:-}" )
}

load_state() {
  [[ -f $AV_STATE ]] || die "Панель не установлена на этом сервере (нет $AV_STATE). Сначала выполните install."
  # shellcheck disable=SC1090
  source "$AV_STATE"
  PANEL_URL=$(panel_url)
}

save_state() {
  mkdir -p "$AV_DIR"
  local tmp v
  tmp=$(mktemp "$AV_DIR/.state.XXXXXX")
  {
    echo "# avtovpn: состояние установки (не редактируйте вручную)"
    for v in SERVER_IP DOMAIN PANEL_PORT PANEL_PATH PANEL_USER CERT_TYPE CERT_FILE KEY_FILE \
             LE_EMAIL CONN_SSH_PORT EXTRA_PORTS INSTALLED_AT; do
      printf '%s=%q\n' "$v" "${!v:-}"
    done
    printf 'UPDATED_AT=%q\n' "$(date -u '+%F %T UTC')"
  } >"$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$AV_STATE"
}

require_root_ubuntu() {
  [[ $EUID -eq 0 ]] || die "Агент должен выполняться от root"
  local os_id os_ver arch
  os_id=$(. /etc/os-release 2>/dev/null; echo "${ID:-}")
  os_ver=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-}")
  [[ $os_id == ubuntu ]] || die "Поддерживается только Ubuntu (обнаружено: ${os_id:-неизвестно})"
  if [[ $os_ver != 24.04 ]]; then
    warn "Скрипт рассчитан на Ubuntu 24.04, обнаружена $os_ver — продолжаю"
  fi
  arch=$(dpkg --print-architecture 2>/dev/null || uname -m)
  case $arch in
    amd64 | arm64) ;;
    *) die "Неподдерживаемая архитектура: $arch (нужна amd64 или arm64)" ;;
  esac
}

# ---------------------------------------------------------------- apt -------
# PID процесса, держащего блокировку apt/dpkg (пусто — свободно).
# Смотрим реальные fcntl-блокировки в /proc/locks, а не имена процессов:
# служба unattended-upgrade-shutdown работает постоянно и блокировку не держит.
apt_lock_holder() {
  local f ino line
  for f in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock; do
    [[ -e $f ]] || continue
    ino=$(stat -c %i "$f" 2>/dev/null || true)
    [[ -n $ino ]] || continue
    line=$(grep -E "[0-9a-f]+:[0-9a-f]+:${ino} " /proc/locks 2>/dev/null | head -n1 || true)
    if [[ -n $line ]]; then
      awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/ && $(i+1) ~ /:/) { print $i; exit } }' <<<"$line"
      return 0
    fi
  done
}

wait_apt() {
  local i pid
  for ((i = 0; i < 120; i++)); do
    pid=$(apt_lock_holder)
    [[ -n $pid ]] || return 0
    if ((i % 6 == 0)); then
      info "apt/dpkg занят другим процессом, жду ($((i * 5)) с): $(ps -o pid=,etime=,args= -p "$pid" 2>/dev/null | cut -c1-120 || echo "PID $pid")"
    fi
    sleep 5
  done
  warn "apt/dpkg занят более 10 минут — продолжаю (apt сам подождёт освобождения блокировки)"
}
apt_update()  { wait_apt; retry 3 run apt-get update -q -o DPkg::Lock::Timeout=600; }
apt_install() { wait_apt; retry 3 run apt-get install "${APT_OPTS[@]}" "$@"; }

# ---------------------------------------------------------------- swap ------
mem_mb()  { awk '/^MemTotal:/  {print int($2 / 1024)}' "$MEMINFO"; }
swap_mb() { awk '/^SwapTotal:/ {print int($2 / 1024)}' "$MEMINFO"; }

# Создать и подключить файл подкачки. fallocate не на всех ФС даёт файл,
# пригодный для swapon, поэтому при неудаче — повтор через dd.
make_swapfile() {
  local size=$1 method
  for method in fallocate dd; do
    rm -f "$SWAPFILE"
    if [[ $method == fallocate ]]; then
      fallocate -l "${size}M" "$SWAPFILE" 2>>"$AV_LOG" || continue
    else
      dd if=/dev/zero of="$SWAPFILE" bs=1M count="$size" status=none 2>>"$AV_LOG" || continue
    fi
    chmod 600 "$SWAPFILE"
    if mkswap "$SWAPFILE" >>"$AV_LOG" 2>&1 && swapon "$SWAPFILE" >>"$AV_LOG" 2>&1; then
      return 0
    fi
  done
  rm -f "$SWAPFILE"
  return 1
}

# Серверам с ОЗУ < 2 ГБ без swap добавляем файл подкачки: без него пики памяти
# (apt, распаковка образа, certbot) приводят к OOM.
ensure_swap() {
  step "Проверка памяти и swap"
  local mem swap size avail
  mem=$(mem_mb)
  swap=$(swap_mb)
  if [[ $SWAP_MODE == off ]]; then
    info "ОЗУ ${mem} МБ, swap ${swap} МБ — создание swap отключено (--no-swap)"
    return 0
  fi
  if ((swap > 0)); then
    info "ОЗУ ${mem} МБ, swap уже есть: ${swap} МБ"
    return 0
  fi
  if ((mem >= 2048)); then
    info "ОЗУ ${mem} МБ — swap не требуется"
    return 0
  fi
  size=$((mem < 1024 ? 2048 : 1024))
  avail=$(df -Pm / | awk 'NR == 2 {print $4}')
  if ((avail < size + 1024)); then
    warn "Мало места на диске (${avail} МБ свободно) — swap не создан"
    return 0
  fi
  if [[ -e $SWAPFILE ]]; then
    warn "$SWAPFILE уже существует, но не подключён — пропускаю"
    return 0
  fi
  if make_swapfile "$size"; then
    if ! grep -q "^$SWAPFILE " "$FSTAB" 2>/dev/null; then
      printf '# avtovpn swap\n%s none swap sw 0 0\n' "$SWAPFILE" >>"$FSTAB"
    fi
    echo "vm.swappiness=10" >"$SWAP_SYSCTL"
    run sysctl -p "$SWAP_SYSCTL" || true
    info "ОЗУ ${mem} МБ — создан swap $SWAPFILE на ${size} МБ (swappiness=10, подключается при загрузке)"
  else
    warn "Не удалось создать swap (возможно, VPS на OpenVZ/LXC не разрешает swap) — продолжаю без него"
  fi
}

remove_swap() {
  [[ -e $SWAPFILE ]] || grep -q "^$SWAPFILE " "$FSTAB" 2>/dev/null || return 0
  if [[ "$(swapon --show=NAME --noheadings 2>/dev/null || true)" == *"$SWAPFILE"* ]]; then
    run swapoff "$SWAPFILE" || warn "Не удалось отключить $SWAPFILE"
  fi
  rm -f "$SWAPFILE" "$SWAP_SYSCTL"
  sed -i -e '/^# avtovpn swap$/d' -e "\#^$SWAPFILE #d" "$FSTAB"
  info "Swap $SWAPFILE удалён"
}

# ------------------------------------------------------------ firewall ------
ufw_allow() {
  run ufw allow "$1" comment "avtovpn: $2"
  info "Открыт порт $1 ($2)"
}

# Порты, которые слушают процессы панели (x-ui, xray) на внешних адресах: "443/tcp" и т. п.
panel_listen_ports() {
  ss -Hlntup 2>/dev/null | awk '
    $0 ~ /\(\("(xray|x-ui)/ {
      addr = $5; n = split(addr, a, ":"); port = a[n]
      host = substr(addr, 1, length(addr) - length(port) - 1)
      if (host ~ /^(127\.|\[::1\]|\[::ffff:127\.)/) next
      print port "/" $1
    }' | sort -u || true
}

firewall_enable() {
  step "Включение firewall (ufw)"
  command -v ufw >/dev/null 2>&1 || apt_install ufw
  ufw_allow "$CONN_SSH_PORT/tcp" "SSH"
  ufw_allow "80/tcp" "certbot HTTP-01"
  if [[ -n $PANEL_PORT ]]; then ufw_allow "$PANEL_PORT/tcp" "панель 3X-UI"; fi
  local p
  for p in ${EXTRA_PORTS//,/ }; do
    ufw_allow "$p" "VPN inbound"
  done
  for p in $(panel_listen_ports); do
    [[ ${p%%/*} == "$PANEL_PORT" ]] && continue
    ufw_allow "$p" "слушает 3X-UI"
  done
  if ufw_active; then
    info "ufw уже был включён — правила добавлены"
  else
    run ufw default deny incoming
    run ufw default allow outgoing
    run ufw --force enable
    info "ufw включён: входящие запрещены, кроме перечисленных портов"
  fi
  info "Порты новых подключений из панели открывайте командой: avtovpn ports open ..."
}

firewall_disable() {
  step "Отключение firewall (ufw)"
  if command -v ufw >/dev/null 2>&1 && ufw_active; then
    run ufw --force disable
    info "ufw выключен"
  else
    info "ufw не включён"
  fi
  local policy
  policy=$(iptables -S INPUT 2>/dev/null | head -n1 || true)
  if [[ $policy == "-P INPUT DROP" || $policy == "-P INPUT REJECT" ]]; then
    warn "В iptables для входящих стоит политика DROP (правила не от ufw) — порты могут оставаться закрытыми"
  fi
  info "Все порты сервера открыты: подключения, созданные в панели, доступны сразу"
  info "Если у хостера есть сетевой firewall (группы безопасности), порты открываются в его панели"
}

setup_firewall() {
  if [[ $FIREWALL == 1 ]]; then firewall_enable; else firewall_disable; fi
}

firewall_state() { if ufw_active; then echo on; else echo off; fi; }

# -------------------------------------------------------------- docker ------
install_docker_official() {
  local arch codename
  arch=$(dpkg --print-architecture) || return 1
  codename=$(. /etc/os-release && echo "${VERSION_CODENAME:-}") || return 1
  [[ -n $codename ]] || return 1
  install -m 0755 -d /etc/apt/keyrings || return 1
  run curl -fsSL --retry 3 --connect-timeout 15 https://download.docker.com/linux/ubuntu/gpg \
      -o /etc/apt/keyrings/docker.asc || return 1
  chmod a+r /etc/apt/keyrings/docker.asc || return 1
  echo "deb [arch=$arch signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $codename stable" \
      >/etc/apt/sources.list.d/docker.list || return 1
  wait_apt
  run apt-get update -q -o DPkg::Lock::Timeout=600 || return 1
  run apt-get install "${APT_OPTS[@]}" docker-ce docker-ce-cli containerd.io \
      docker-buildx-plugin docker-compose-plugin || return 1
}

install_docker() {
  step "Установка Docker"
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    info "Docker уже установлен"
  elif install_docker_official; then
    info "Docker установлен из официального репозитория docker.com"
  else
    warn "Не удалось установить Docker из репозитория docker.com — ставлю пакеты Ubuntu (docker.io)"
    rm -f /etc/apt/sources.list.d/docker.list /etc/apt/keyrings/docker.asc
    apt_update
    apt_install docker.io docker-compose-v2
  fi
  run systemctl enable --now docker
  docker compose version >/dev/null 2>&1 || fail "Не найден плагин docker compose"
  info "$(docker --version 2>/dev/null || true); compose $(docker compose version --short 2>/dev/null || true)"
}

# ------------------------------------------------------ сертификаты ---------
install_certbot() {
  step "Установка certbot"
  if command -v certbot >/dev/null 2>&1; then
    info "certbot уже установлен"
  else
    apt_install certbot
  fi
  info "$(certbot --version 2>&1 || true)"
  if ! run systemctl enable --now certbot.timer; then
    warn "Не удалось включить certbot.timer"
  fi
}

check_dns() {
  if [[ $SKIP_DNS_CHECK == 1 ]]; then
    warn "Проверка DNS пропущена (--skip-dns-check)"
    return 0
  fi
  step "Проверка DNS: $DOMAIN → $SERVER_IP"
  local fam=ahostsv4 ips="" i
  [[ $SERVER_IP == *:* ]] && fam=ahostsv6
  for ((i = 0; i < 6; i++)); do
    ips=$(getent "$fam" "$DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
    if [[ -n $ips ]]; then break; fi
    sleep 5
  done
  [[ -n $ips ]] || die "Домен $DOMAIN не резолвится. Создайте A-запись $DOMAIN → $SERVER_IP, дождитесь обновления DNS и повторите."
  if ! grep -qwF -- "$SERVER_IP" <<<"$ips"; then
    die "Домен $DOMAIN указывает на ${ips% }, а не на $SERVER_IP. Исправьте A-запись (или используйте --skip-dns-check, если сервер за NAT)."
  fi
  info "OK: $DOMAIN → ${ips% }"
}

make_self_signed() {
  mkdir -p "$AV_CERT_DIR"
  local san="DNS:$DOMAIN"
  if [[ -n $SERVER_IP ]]; then san="$san,IP:$SERVER_IP"; fi
  run openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$DOMAIN" \
      -addext "subjectAltName=$san" \
      -keyout "$AV_CERT_DIR/privkey.pem" -out "$AV_CERT_DIR/fullchain.pem"
  chmod 600 "$AV_CERT_DIR/privkey.pem"
  CERT_TYPE=selfsigned
  CERT_FILE=$AV_CERT_DIR/fullchain.pem
  KEY_FILE=$AV_CERT_DIR/privkey.pem
  warn "Используется САМОПОДПИСАННЫЙ сертификат — браузер покажет предупреждение"
}

obtain_cert() {
  step "Получение SSL-сертификата Let's Encrypt для $DOMAIN"
  if port_busy 80; then
    fail "Порт 80 занят — certbot не сможет пройти проверку HTTP-01: $(ss -Hltnp 'sport = :80' 2>/dev/null || true)"
  fi
  local args=(certonly --standalone --non-interactive --agree-tos --preferred-challenges http
              --cert-name "$DOMAIN" -d "$DOMAIN")
  if [[ -n $LE_EMAIL ]]; then args+=(--email "$LE_EMAIL"); else args+=(--register-unsafely-without-email); fi
  if [[ $FORCE_RENEW == 1 ]]; then args+=(--force-renewal); else args+=(--keep-until-expiring); fi

  if run certbot "${args[@]}"; then
    CERT_TYPE=letsencrypt
    CERT_FILE=/etc/letsencrypt/live/$DOMAIN/fullchain.pem
    KEY_FILE=/etc/letsencrypt/live/$DOMAIN/privkey.pem
    info "Сертификат получен, действует до: $(cert_enddate "$CERT_FILE")"
  elif [[ $SELF_SIGNED_FALLBACK == 1 ]]; then
    warn "Let's Encrypt не выдал сертификат (подробности в $AV_LOG)"
    make_self_signed
  else
    fail "Let's Encrypt не выдал сертификат для $DOMAIN. Проверьте, что домен указывает на сервер и порт 80 доступен из интернета."
  fi
}

install_renew_hook() {
  mkdir -p "$(dirname "$LE_HOOK")"
  cat >"$LE_HOOK" <<'EOF'
#!/bin/sh
# avtovpn: перезапуск панели 3X-UI после обновления её сертификата Let's Encrypt.
[ -f /opt/avtovpn/avtovpn.env ] || exit 0
DOMAIN=$(sed -n "s/^DOMAIN=//p" /opt/avtovpn/avtovpn.env | tr -d "'\"")
[ "$RENEWED_LINEAGE" = "/etc/letsencrypt/live/$DOMAIN" ] || exit 0
docker restart 3xui_app >/dev/null 2>&1 || true
EOF
  chmod 755 "$LE_HOOK"
  info "Хук перезапуска панели после автообновления сертификата: $LE_HOOK"
}

check_renewal() {
  [[ $CERT_TYPE == letsencrypt ]] || return 0
  step "Проверка автообновления сертификата"
  if systemctl is-active --quiet certbot.timer; then
    info "Таймер certbot.timer активен (проверка обновления дважды в сутки)"
  else
    warn "certbot.timer не активен — автообновление сертификата не будет работать"
  fi
  if run certbot renew --dry-run --cert-name "$DOMAIN" --no-random-sleep-on-renew; then
    info "Тестовое обновление сертификата (dry-run) прошло успешно"
  else
    warn "Тестовое обновление сертификата (dry-run) не прошло — подробности в $AV_LOG"
  fi
}

# --------------------------------------------------------------- 3X-UI ------
write_compose() {
  mkdir -p "$AV_DIR/db" "$AV_CERT_DIR" /etc/letsencrypt
  local tz
  tz=$(timedatectl show -p Timezone --value 2>/dev/null || true)
  cat >"$AV_COMPOSE" <<EOF
# Сгенерировано avtovpn. Не редактируйте вручную.
name: avtovpn
services:
  $SERVICE:
    image: $IMAGE
    container_name: $CONTAINER
    network_mode: host
    restart: unless-stopped
    tty: true
    cap_add:
      - NET_ADMIN
      - NET_RAW
    environment:
      TZ: "${tz:-UTC}"
      XRAY_VMESS_AEAD_FORCED: "false"
      XUI_ENABLE_FAIL2BAN: "true"
    volumes:
      - $AV_DIR/db/:/etc/x-ui/
      - $AV_CERT_DIR/:$AV_CERT_DIR/:ro
      - /etc/letsencrypt/:/etc/letsencrypt/:ro
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
EOF
  info "Создан $AV_COMPOSE"
}

# Запустить CLI x-ui внутри одноразового контейнера (панель должна быть остановлена).
xui_cli() {
  printf '+ x-ui %s (аргументы скрыты)\n' "$1" >>"$AV_LOG"
  docker compose -f "$AV_COMPOSE" run --rm --no-deps -T --entrypoint /app/x-ui "$SERVICE" "$@" >>"$AV_LOG" 2>&1
}

panel_stop() {
  if container_running; then
    info "Остановка контейнера $CONTAINER"
    run compose stop
  fi
}

panel_start() {
  run compose up -d --remove-orphans
  info "Контейнер $CONTAINER запущен"
}

configure_panel() {
  step "Настройка панели 3X-UI (логин, пароль, порт, путь, сертификат)"
  panel_stop
  xui_cli setting -username "$PANEL_USER" -password "$PANEL_PASS" -port "$PANEL_PORT" -webBasePath "$PANEL_PATH"
  xui_cli cert -webCert "$CERT_FILE" -webCertKey "$KEY_FILE"
  info "Порт: $PANEL_PORT, путь: $PANEL_PATH, логин: $PANEL_USER"
}

# $1 = 1 — дополнительно проверить вход с PANEL_USER/PANEL_PASS
verify_panel() {
  step "Проверка работы панели"
  PANEL_URL=$(panel_url)
  local i
  for ((i = 0; i < 30; i++)); do
    if container_running; then break; fi
    sleep 2
  done
  container_running || fail "Контейнер $CONTAINER не запущен"
  info "Контейнер $CONTAINER работает (3X-UI $(panel_version))"

  for ((i = 0; i < 45; i++)); do
    if port_busy "$PANEL_PORT"; then break; fi
    sleep 2
  done
  port_busy "$PANEL_PORT" || fail "Панель не слушает порт $PANEL_PORT"
  info "Панель слушает порт $PANEL_PORT"

  local curl_opts=(-sS --max-time 20 --resolve "$DOMAIN:$PANEL_PORT:127.0.0.1")
  [[ $CERT_TYPE == selfsigned ]] && curl_opts+=(-k)
  local code="000"
  for ((i = 0; i < 10; i++)); do
    code=$(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code}' "$PANEL_URL" 2>>"$AV_LOG" || true)
    if [[ $code == 200 ]]; then break; fi
    sleep 3
  done
  [[ $code == 200 ]] || fail "Панель отвечает кодом HTTP ${code:-000} по адресу $PANEL_URL (ожидался 200)"
  if [[ $CERT_TYPE == selfsigned ]]; then
    info "HTTPS работает (HTTP 200), сертификат самоподписанный"
  else
    info "HTTPS работает (HTTP 200), сертификат валиден для $DOMAIN"
  fi

  if [[ ${1:-0} == 1 ]]; then
    check_login "${curl_opts[@]}"
  fi
}

# Проверка входа: 3X-UI требует CSRF-токен (GET {base}csrf-token → заголовок X-CSRF-Token)
# и cookie сессии «3x-ui». Старые версии без этого эндпоинта принимают вход без токена.
check_login() {
  local jar token resp code
  jar=$(mktemp)
  token=$(curl "$@" -c "$jar" -b "$jar" "${PANEL_URL}csrf-token" 2>>"$AV_LOG" \
            | sed -n 's/.*"obj"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' || true)
  local hdr=()
  if [[ -n $token ]]; then hdr=(-H "X-CSRF-Token: $token"); fi
  resp=$(curl "$@" -c "$jar" -b "$jar" "${hdr[@]}" -w '\n%{http_code}' \
            --data-urlencode "username=$PANEL_USER" --data-urlencode "password=$PANEL_PASS" \
            "${PANEL_URL}login" 2>>"$AV_LOG" || true)
  rm -f "$jar"
  code=${resp##*$'\n'}
  resp=${resp%$'\n'*}
  local re_ok='"success"[[:space:]]*:[[:space:]]*true' re_bad='"success"[[:space:]]*:[[:space:]]*false'
  if [[ $resp =~ $re_ok ]]; then
    info "Вход в панель с заданными логином и паролем работает"
  elif [[ $resp =~ $re_bad ]]; then
    fail "Панель отклонила логин/пароль: ${resp:0:300}"
  else
    warn "Не удалось проверить вход в панель (HTTP $code, ответ: ${resp:0:200}) — проверьте вход вручную"
  fi
}

emit_results() {
  result URL "$(panel_url)"
  result DOMAIN "$DOMAIN"
  result PORT "$PANEL_PORT"
  result PATH "$PANEL_PATH"
  result USER "$PANEL_USER"
  result CERT_TYPE "$CERT_TYPE"
  result CERT_EXPIRES "$(cert_enddate "$CERT_FILE")"
  result VERSION "$(panel_version)"
  result EXTRA_PORTS "$EXTRA_PORTS"
  result FIREWALL "$(firewall_state)"
}

# ============================================================ действия ======
do_install() {
  require_root_ubuntu
  [[ -n $SERVER_IP && -n $DOMAIN && -n $PANEL_PORT && -n $PANEL_PATH && -n $PANEL_USER && -n $PANEL_PASS ]] \
    || die "Не заданы обязательные параметры установки"
  if [[ -f $AV_STATE ]] || container_exists; then
    die "Панель уже установлена на этом сервере. Используйте команду reinstall."
  fi
  if systemctl is-active --quiet x-ui 2>/dev/null; then
    die "На сервере работает 3X-UI, установленный без Docker (служба x-ui). Удалите его (x-ui uninstall) и повторите."
  fi

  ensure_swap

  step "Обновление списка пакетов"
  apt_update
  if [[ $UPGRADE == 1 ]]; then
    step "Обновление установленных пакетов (apt upgrade)"
    wait_apt
    retry 2 run apt-get upgrade "${APT_OPTS[@]}"
  fi

  step "Установка базовых пакетов"
  apt_install ca-certificates curl gnupg openssl iproute2 procps iptables

  if port_busy "$PANEL_PORT"; then
    if [[ $PANEL_PORT_AUTO == 1 ]]; then
      local i
      for ((i = 0; i < 50; i++)); do
        PANEL_PORT=$(shuf -i 20000-60000 -n 1)
        if ! port_busy "$PANEL_PORT"; then break; fi
      done
      port_busy "$PANEL_PORT" && die "Не удалось подобрать свободный порт для панели"
      info "Порт панели изменён на свободный: $PANEL_PORT"
    else
      die "Порт $PANEL_PORT уже занят: $(ss -Hltnp "sport = :$PANEL_PORT" 2>/dev/null || true)"
    fi
  fi

  setup_firewall
  install_docker
  install_certbot
  check_dns
  obtain_cert

  step "Подготовка конфигурации 3X-UI"
  write_compose

  step "Загрузка последней версии образа 3X-UI ($IMAGE)"
  retry 3 run compose pull
  info "Образ загружен"

  configure_panel

  step "Запуск панели 3X-UI"
  panel_start
  install_renew_hook
  INSTALLED_AT=$(date -u '+%F %T UTC')
  save_state

  verify_panel 1
  check_renewal
  emit_results
  log "Установка завершена"
}

purge_packages() {
  step "Удаление Docker и certbot (--purge)"
  run systemctl disable --now certbot.timer || true
  wait_apt
  local pkgs=() p
  for p in docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin \
           docker-ce-rootless-extras docker.io docker-compose-v2 certbot python3-certbot; do
    if dpkg -s "$p" >/dev/null 2>&1; then pkgs+=("$p"); fi
  done
  if ((${#pkgs[@]} > 0)); then
    retry 2 run apt-get purge "${APT_OPTS[@]}" "${pkgs[@]}"
  fi
  run apt-get autoremove "${APT_OPTS[@]}" || true
  rm -rf /var/lib/docker /var/lib/containerd /etc/apt/sources.list.d/docker.list /etc/apt/keyrings/docker.asc
  if [[ $KEEP_CERTS != 1 ]]; then rm -rf /etc/letsencrypt; fi
  info "Пакеты удалены"
  remove_swap
}

do_uninstall() {
  require_root_ubuntu
  step "Удаление установленной панели 3X-UI"
  local old_domain old_port old_type
  old_domain=$(state_get DOMAIN)
  old_port=$(state_get PANEL_PORT)
  old_type=$(state_get CERT_TYPE)

  if command -v docker >/dev/null 2>&1; then
    if [[ -f $AV_COMPOSE ]]; then
      run compose down --remove-orphans || warn "docker compose down завершился с ошибкой"
    fi
    if container_exists; then run docker rm -f "$CONTAINER"; fi
    if docker image inspect "$IMAGE" >/dev/null 2>&1; then
      run docker image rm -f "$IMAGE" || warn "Не удалось удалить образ $IMAGE"
    fi
    info "Контейнер и образ 3X-UI удалены"
  fi

  if [[ -n $old_domain && $old_type == letsencrypt ]] && command -v certbot >/dev/null 2>&1; then
    if [[ $KEEP_CERTS == 1 ]]; then
      info "Сертификат $old_domain сохранён (--keep-certs)"
    elif [[ -d /etc/letsencrypt/live/$old_domain ]]; then
      if run certbot delete --cert-name "$old_domain" --non-interactive; then
        info "Сертификат $old_domain удалён"
      else
        warn "Не удалось удалить сертификат $old_domain"
      fi
    fi
  fi
  rm -f "$LE_HOOK"

  if [[ -n $old_port ]] && command -v ufw >/dev/null 2>&1; then
    run ufw delete allow "$old_port/tcp" || true
    info "Правило firewall для порта панели $old_port удалено"
  fi

  rm -rf "$AV_DIR"
  info "Каталог $AV_DIR (база панели, настройки) удалён"

  if [[ $PURGE == 1 ]]; then purge_packages; fi
  log "Удаление завершено"
}

do_reinstall() {
  do_uninstall
  do_install
}

do_domain() {
  require_root_ubuntu
  load_state
  [[ -n $NEW_DOMAIN ]] || die "Не задано новое доменное имя"
  local old_domain=$DOMAIN old_type=$CERT_TYPE
  DOMAIN=$NEW_DOMAIN
  if [[ -n $NEW_EMAIL ]]; then LE_EMAIL=$NEW_EMAIL; fi
  if [[ $DOMAIN == "$old_domain" && $old_type == letsencrypt ]]; then
    FORCE_RENEW=1
    info "Домен не меняется — сертификат будет перевыпущен"
  fi

  install_certbot
  check_dns
  if ufw_active; then run ufw allow 80/tcp comment "avtovpn: certbot HTTP-01"; fi
  obtain_cert

  step "Применение сертификата в панели"
  panel_stop
  xui_cli cert -webCert "$CERT_FILE" -webCertKey "$KEY_FILE"
  panel_start
  install_renew_hook
  save_state

  verify_panel 0

  if [[ $old_type == letsencrypt && $old_domain != "$DOMAIN" && -d /etc/letsencrypt/live/$old_domain ]]; then
    step "Удаление старого сертификата $old_domain"
    if run certbot delete --cert-name "$old_domain" --non-interactive; then
      info "Старый сертификат удалён"
    else
      warn "Не удалось удалить старый сертификат $old_domain"
    fi
  fi
  check_renewal
  emit_results
}

do_password() {
  require_root_ubuntu
  load_state
  [[ -n $NEW_PASS ]] || die "Не задан новый пароль"
  if [[ -z $NEW_USER ]]; then NEW_USER=$PANEL_USER; fi
  [[ -n $NEW_USER ]] || die "Текущий логин панели неизвестен — укажите его через --panel-user"

  step "Смена логина/пароля панели"
  PANEL_USER=$NEW_USER
  PANEL_PASS=$NEW_PASS
  panel_stop
  xui_cli setting -username "$PANEL_USER" -password "$PANEL_PASS"
  panel_start
  save_state
  verify_panel 1
  emit_results
}

do_port() {
  require_root_ubuntu
  load_state
  [[ $NEW_PORT =~ ^[0-9]+$ ]] && ((NEW_PORT >= 1 && NEW_PORT <= 65535)) || die "Некорректный порт: $NEW_PORT"
  [[ $NEW_PORT != "$PANEL_PORT" ]] || die "Панель уже работает на порту $NEW_PORT"
  [[ $NEW_PORT != 80 && $NEW_PORT != "$CONN_SSH_PORT" ]] || die "Порт $NEW_PORT зарезервирован (SSH/certbot)"
  if port_busy "$NEW_PORT"; then
    die "Порт $NEW_PORT уже занят: $(ss -Hltnp "sport = :$NEW_PORT" 2>/dev/null || true)"
  fi

  local old_port=$PANEL_PORT
  step "Смена порта панели: $old_port → $NEW_PORT"
  if ufw_active; then ufw_allow "$NEW_PORT/tcp" "панель 3X-UI"; fi
  panel_stop
  xui_cli setting -port "$NEW_PORT"
  PANEL_PORT=$NEW_PORT
  panel_start
  save_state
  verify_panel 0
  if ufw_active; then
    run ufw delete allow "$old_port/tcp" || true
    info "Старый порт $old_port закрыт в firewall"
  fi
  emit_results
}

do_restart_panel() {
  require_root_ubuntu
  load_state
  step "Перезапуск контейнера 3X-UI"
  if container_exists; then run compose restart; else run compose up -d; fi
  info "Контейнер перезапущен"
  verify_panel 0
  emit_results
}

do_reboot() {
  require_root_ubuntu
  step "Перезагрузка сервера"
  if [[ -f $AV_STATE ]]; then
    info "Контейнер 3X-UI (restart: unless-stopped) запустится автоматически после загрузки"
  fi
  run systemd-run --on-active=3 --timer-property=AccuracySec=100ms /bin/systemctl reboot
  info "Перезагрузка запланирована через 3 секунды"
}

do_status() {
  require_root_ubuntu
  load_state
  step "Состояние сервера"
  info "ОС: $(. /etc/os-release; echo "$PRETTY_NAME"), $(uptime -p 2>/dev/null || true)"
  info "Память: ОЗУ $(mem_mb) МБ, доступно $(awk '/^MemAvailable:/ {print int($2 / 1024)}' "$MEMINFO") МБ, swap $(swap_mb) МБ"
  info "Docker: $(docker --version 2>/dev/null || echo 'не установлен')"
  info "Контейнер $CONTAINER: $(docker inspect -f '{{.State.Status}}, запущен {{.State.StartedAt}}' "$CONTAINER" 2>/dev/null || echo 'не найден')"
  info "Сертификат: $CERT_TYPE, действует до $(cert_enddate "$CERT_FILE")"
  info "Автообновление: certbot.timer — $(systemctl is-active certbot.timer 2>/dev/null || true)"
  step "Firewall"
  if ufw_active; then show ufw status; else info "ufw выключен — все порты открыты"; fi
  verify_panel 0
  emit_results
}

do_ports() {
  require_root_ubuntu
  if ! ufw_active; then
    step "Firewall"
    info "ufw выключен — все порты сервера открыты, открывать их не нужно"
    info "Включить firewall: avtovpn firewall on"
    return 0
  fi
  local p base panel_port
  panel_port=$(state_get PANEL_PORT)
  case $PORTS_OP in
    open)
      step "Открытие портов в firewall"
      for p in $PORTS_LIST; do ufw_allow "$p" "VPN inbound"; done
      if [[ -f $AV_STATE ]]; then
        load_state
        for p in $PORTS_LIST; do
          if [[ " $EXTRA_PORTS " != *" $p "* ]]; then EXTRA_PORTS="${EXTRA_PORTS:+$EXTRA_PORTS }$p"; fi
        done
        save_state
      fi
      ;;
    close)
      step "Закрытие портов в firewall"
      for p in $PORTS_LIST; do
        base=${p%%/*}
        if [[ $base == 80 || $base == "$CONN_SSH_PORT" || $base == "$panel_port" ]]; then
          warn "Порт $p используется SSH/certbot/панелью — пропускаю"
          continue
        fi
        run ufw delete allow "$p" || true
        info "Закрыт порт $p"
      done
      if [[ -f $AV_STATE ]]; then
        load_state
        local kept="" e
        for e in $EXTRA_PORTS; do
          if [[ " $PORTS_LIST " != *" $e "* ]]; then kept="${kept:+$kept }$e"; fi
        done
        EXTRA_PORTS=$kept
        save_state
      fi
      ;;
    list) ;;
    *) die "Неизвестная операция с портами: $PORTS_OP" ;;
  esac
  step "Правила firewall"
  show ufw status verbose
}

do_firewall() {
  require_root_ubuntu
  local ssh_port=$CONN_SSH_PORT
  if [[ -f $AV_STATE ]]; then load_state; fi
  CONN_SSH_PORT=$ssh_port
  case $FW_OP in
    on)  firewall_enable ;;
    off) firewall_disable ;;
    *)   die "Неизвестная операция с firewall: ${FW_OP:-<пусто>}" ;;
  esac
  if ufw_active; then
    step "Правила firewall"
    show ufw status verbose
  fi
  result FIREWALL "$(firewall_state)"
}

main() {
  touch "$AV_LOG" && chmod 600 "$AV_LOG"
  printf '\n%s ===== avtovpn: %s =====\n' "$(date '+%F %T')" "$ACTION" >>"$AV_LOG"
  case $ACTION in
    install)       do_install ;;
    reinstall)     do_reinstall ;;
    uninstall)     do_uninstall ;;
    domain)        do_domain ;;
    password)      do_password ;;
    port)          do_port ;;
    restart-panel) do_restart_panel ;;
    reboot)        do_reboot ;;
    status)        do_status ;;
    ports)         do_ports ;;
    firewall)      do_firewall ;;
    *)             die "Неизвестное действие: ${ACTION:-<пусто>}" ;;
  esac
}

main
