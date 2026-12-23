#!/usr/bin/env bash
# Установка rkn-extra-block (root).
# Дистрибутивы: Debian/Ubuntu (apt-get), Alma/Rocky/RHEL 7-9 (dnf/yum),
# Alpine (apk). Достаточно legacy-iptables: nft не требуется.
# Фазы: preflight, packages, download, files, services, blocking, verify.
# Без аргумента (или 'all') выполняется весь цикл: так работают repair и
# ручной запуск. Панель запускает фазы по одной, чтобы показывать прогресс.
set -euo pipefail

# An interactive prompt (needrestart, tzdata, ...) would hang the panel's SSH run.
export DEBIAN_FRONTEND=noninteractive

# Install/repair/upgrade ship the files from the panel checkout. The mutable
# GitHub branch is never used: a firewall script must not change under us.
STAGE="${RKN_STAGE_DIR:-/tmp/amnezia-rkn-stage}"
RKN_PAYLOAD_FILES="rkn-extra-block.sh rkn-extra-block.service rkn-extra-block.timer rkn-extra-block-ensure.service rkn-extra-block-ensure.timer rkn-agent.sh rkn-agent.service rkn-agent.timer"
APT_LOG=""
IPSET_LOG=""
PKG_MGR=""

cleanup() {
    if [ -n "$APT_LOG" ]; then rm -f "$APT_LOG"; fi
    if [ -n "$IPSET_LOG" ]; then rm -f "$IPSET_LOG"; fi
}
trap cleanup EXIT

# Пакетный менеджер определяется по факту наличия бинаря, а не по
# /etc/os-release: на Alma/Rocky 8/9 есть dnf, на RHEL 7 — yum, на Alpine —
# apk. Порядок фиксирован: иначе хост с двумя менеджерами вёл бы себя
# непредсказуемо.
detect_pkg_mgr() {
    local m
    for m in apt-get dnf yum apk; do
        if command -v "$m" >/dev/null 2>&1; then
            printf '%s' "$m"
            return 0
        fi
    done
    return 1
}

# Ошибка без менеджера пакетов — с точным списком, что поставить руками.
# Молчаливый выход запрещён: иначе панель покажет «установлено» на пустом месте.
manual_packages_hint() {
    printf '%s\n' \
        "ERROR: no supported package manager found (apt-get, dnf, yum, apk)." \
        "       Install these packages manually and re-run the install:" \
        "         iptables        - firewall rules (ip6tables and nft are optional)" \
        "         ipset           - block lists (without it the plugin is degraded)" \
        "         curl            - list download" \
        "         tar, coreutils  - payload unpack and checksum (sha256sum, base64)" \
        "         util-linux      - flock, the plugin lock" \
        "       Debian/Ubuntu:   apt-get install iptables ipset curl tar coreutils util-linux" \
        "       Alma/Rocky/RHEL: dnf install iptables ipset curl tar coreutils util-linux" \
        "       Alpine:          apk add iptables ipset curl tar coreutils util-linux" >&2
}
# Обязательный минимум. iptables-persistent/netfilter-persistent не нужен:
# правила восстанавливает собственный unit rkn-extra-block.service, поэтому
# установка не должна тянуть чужой persistence-пакет (на Debian он к тому же
# конфликтует с nft-вариантом). nft и iptables-nft сознательно не требуются.
pkg_install_required() {
    APT_LOG=$(mktemp /tmp/rkn-pkg.XXXXXXXXXX.log)
    case "$PKG_MGR" in
    apt-get)
        apt-get update -qq || true
        if ! apt-get install -y -qq iptables curl tar coreutils util-linux >"$APT_LOG" 2>&1; then
            echo "ERROR: package installation failed (iptables curl tar coreutils util-linux)." >&2
            tail -n 30 "$APT_LOG" >&2
            exit 1
        fi
        ;;
    dnf|yum)
        # makecache может упасть без сети, но не должен валить установку:
        # install всё равно попробует обновить метаданные сам.
        "$PKG_MGR" makecache -q >/dev/null 2>&1 || true
        if ! "$PKG_MGR" install -y iptables curl tar coreutils util-linux >"$APT_LOG" 2>&1; then
            echo "ERROR: package installation failed (iptables curl tar coreutils util-linux)." >&2
            tail -n 30 "$APT_LOG" >&2
            exit 1
        fi
        # iptables-services даёт systemd-unit сохранения правил. В Fedora 36+
        # и в минимальных образах пакета может не быть; плагину он не нужен,
        # потому что правила восстанавливает rkn-extra-block.service.
        if ! "$PKG_MGR" install -y iptables-services >>"$APT_LOG" 2>&1; then
            echo "rknblock: packages: iptables-services unavailable (optional, ignored)"
        fi
        ;;
    apk)
        apk update -q >/dev/null 2>&1 || true
        if ! apk add --no-cache iptables curl tar coreutils util-linux >"$APT_LOG" 2>&1; then
            echo "ERROR: package installation failed (iptables curl tar coreutils util-linux)." >&2
            tail -n 30 "$APT_LOG" >&2
            exit 1
        fi
        ;;
    esac
    if ! command -v flock >/dev/null 2>&1; then
        echo "ERROR: flock not found (util-linux)" >&2
        exit 1
    fi
}

# ipset — единственная зависимость, без которой плагин деградирует, но
# установка обязана продолжаться (N6). Возвращает 1, если пакет поставить не
# удалось: вызывающий код печатает статус DEGRADED и инструкцию, а не die.
pkg_install_ipset() {
    if command -v ipset >/dev/null 2>&1; then
        echo "rknblock: packages: ipset already present"
        return 0
    fi
    IPSET_LOG=$(mktemp /tmp/rkn-ipset.XXXXXXXXXX.log)
    case "$PKG_MGR" in
        apt-get) apt-get install -y -qq ipset >"$IPSET_LOG" 2>&1 || true ;;
        dnf|yum) "$PKG_MGR" install -y ipset >"$IPSET_LOG" 2>&1 || true ;;
        apk) apk add --no-cache ipset >"$IPSET_LOG" 2>&1 || true ;;
    esac
    if command -v ipset >/dev/null 2>&1; then
        echo "rknblock: packages: ipset installed"
        return 0
    fi
    echo "WARNING: ipset is not available on this host (package install failed)." >&2
    echo "WARNING: the plugin stays installed but DEGRADED: block lists cannot be loaded." >&2
    echo "         Install ipset (package + kernel module ip_set) and re-run the install:" >&2
    echo "           Debian/Ubuntu:   apt-get install ipset" >&2
    echo "           Alma/Rocky/RHEL: dnf install ipset && modprobe ip_set" >&2
    echo "           Alpine:          apk add ipset" >&2
    if [ -s "$IPSET_LOG" ]; then tail -n 5 "$IPSET_LOG" >&2; fi
    return 1
}

# Таблица «есть/нет» после установки. Обязательные компоненты (iptables,
# curl, flock, tar/sha256sum/base64) валят установку с понятным текстом.
# ipset/nft/restore — только статус: без nft и без restore-утилиты плагин
# обязан работать (хост с legacy-iptables), а без ipset он честно DEGRADED.
check_dependency_table() {
    local missing="" degraded="" restore_bin="" ver
    echo "rknblock: packages: dependency check"
    printf '  %-20s %-8s %s\n' "component" "status" "detail"

    if command -v iptables >/dev/null 2>&1; then
        ver=$(iptables -V 2>&1 || true)
        printf '  %-20s %-8s %s\n' "iptables" "yes" "$ver"
    else
        printf '  %-20s %-8s %s\n' "iptables" "NO" "required"
        missing="$missing iptables"
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        printf '  %-20s %-8s %s\n' "ip6tables" "yes" "$(ip6tables -V 2>&1 || true)"
    else
        printf '  %-20s %-8s %s\n' "ip6tables" "no" "optional (v4 only)"
    fi
    for restore_bin in iptables-restore iptables-legacy-restore iptables-nft-restore; do
        if command -v "$restore_bin" >/dev/null 2>&1; then break; fi
        restore_bin=""
    done
    if [ -n "$restore_bin" ]; then
        printf '  %-20s %-8s %s\n' "iptables-restore" "yes" "$restore_bin"
    else
        printf '  %-20s %-8s %s\n' "iptables-restore" "no" "optional (no recreate path)"
    fi
    if command -v ipset >/dev/null 2>&1; then
        printf '  %-20s %-8s %s\n' "ipset" "yes" "$(ipset --version 2>&1 || true)"
    else
        printf '  %-20s %-8s %s\n' "ipset" "NO" "block lists unavailable"
        degraded="$degraded ipset"
    fi
    if command -v nft >/dev/null 2>&1; then
        printf '  %-20s %-8s %s\n' "nft" "yes" "optional"
    else
        printf '  %-20s %-8s %s\n' "nft" "no" "optional (legacy iptables is enough)"
    fi
    for ver in curl flock tar sha256sum base64; do
        if command -v "$ver" >/dev/null 2>&1; then
            printf '  %-20s %-8s %s\n' "$ver" "yes" "required"
        else
            printf '  %-20s %-8s %s\n' "$ver" "NO" "required"
            missing="$missing $ver"
        fi
    done

    if [ -n "$missing" ]; then
        echo "rknblock: packages: FAILED - missing required:$missing" >&2
        echo "       The plugin cannot work without them; install the packages and re-run." >&2
        exit 1
    fi
    if [ -n "$degraded" ]; then
        echo "rknblock: packages: DEGRADED - unavailable:$degraded"
        echo "       Installation continues, but block lists cannot be loaded until"
        echo "       ipset is installed (package ipset + kernel module ip_set)."
        return 0
    fi
    echo "rknblock: packages: OK - all dependencies present"
}

# A half-configured package left by an earlier failure makes every subsequent
# apt-get call fail with "dpkg returned an error code (1)". Report the real
# cause instead of apport noise, and do not try to repair the host silently.
# На rpm-хостах dpkg нет: проверка пропускается, а не валит установку.
phase_preflight() {
    echo "rknblock: preflight: checking bundled payload prerequisites"
    for dep in tar sha256sum base64; do
        if ! command -v "$dep" >/dev/null 2>&1; then
            echo "ERROR: required tool '$dep' is not installed; cannot verify and unpack the bundled payload." >&2
            echo "       Install coreutils/tar (base packages of any supported distro) and re-run the install." >&2
            exit 1
        fi
    done
    if command -v dpkg >/dev/null 2>&1; then
        AUDIT=$(dpkg --audit 2>&1 || true)
        if [ -n "$AUDIT" ]; then
            echo "ERROR: dpkg is in an inconsistent state. Run 'sudo dpkg --configure -a' on the server, then retry." >&2
            echo "$AUDIT" >&2
            exit 1
        fi
        echo "rknblock: preflight: dpkg is consistent"
    else
        echo "rknblock: preflight: dpkg not present (rpm/apk host), skipped"
    fi
}

phase_packages() {
    local detected=""
    if detected=$(detect_pkg_mgr); then
        PKG_MGR="$detected"
    else
        manual_packages_hint
        exit 1
    fi
    echo "rknblock: packages: package manager: $PKG_MGR"
    pkg_install_required
    echo "rknblock: packages: required packages installed"
    if ! pkg_install_ipset; then
        echo "rknblock: packages: continuing without ipset (degraded)"
    fi
    check_dependency_table
}
phase_download() {
    # The panel extracts the bundled archive into $STAGE/repo. If it is not
    # there we fail: downloading from a mutable branch would make the installed
    # firewall depend on whatever `main` contains at that moment.
    echo "rknblock: download: checking bundled payload in $STAGE/repo"
    local f missing=0
    for f in $RKN_PAYLOAD_FILES; do
        if [ ! -f "$STAGE/repo/$f" ]; then
            echo "ERROR: bundled payload is missing $STAGE/repo/$f" >&2
            missing=1
        fi
    done
    if [ "$missing" -ne 0 ]; then
        echo "ERROR: refusing to download RKN files from a mutable branch; re-run the panel install" >&2
        exit 1
    fi
    echo "rknblock: download: bundled payload ready"
}

phase_files() {
    echo "rknblock: files: installing scripts and units"
    install -m 0755 "$STAGE/repo/rkn-extra-block.sh" /usr/local/sbin/rkn-extra-block
    install -m 0755 "$STAGE/repo/rkn-agent.sh" /usr/local/sbin/rkn-agent-collect
    install -m 0644 "$STAGE/repo/rkn-extra-block.service" /etc/systemd/system/rkn-extra-block.service
    install -m 0644 "$STAGE/repo/rkn-extra-block.timer" /etc/systemd/system/rkn-extra-block.timer
    install -m 0644 "$STAGE/repo/rkn-extra-block-ensure.service" /etc/systemd/system/rkn-extra-block-ensure.service
    install -m 0644 "$STAGE/repo/rkn-extra-block-ensure.timer" /etc/systemd/system/rkn-extra-block-ensure.timer
    install -m 0644 "$STAGE/repo/rkn-agent.service" /etc/systemd/system/rkn-agent.service
    install -m 0644 "$STAGE/repo/rkn-agent.timer" /etc/systemd/system/rkn-agent.timer
    mkdir -p /etc/logrotate.d
    cat > /etc/logrotate.d/rkn-extra-block <<'EOF'
/var/log/rkn-extra-block.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF
    mkdir -p /etc/rkn-extra-block
    if [ ! -f /etc/rkn-extra-block/config ]; then
        cat > /etc/rkn-extra-block/config <<'EOF'
# Источники списков C24Be/AS_Network_List (менять не обязательно)
URL_IN4="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-v4.ipset"
URL_IN6="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-v6.ipset"
URL_OUT4="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-vk-v4.ipset"
URL_OUT6="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-vk-v6.ipset"
# Docker backend nftables (unsupported): auto = verify fails, disabled = host-only.
RKN_DOCKER_ENFORCEMENT="auto"
EOF
        echo "rknblock: files: default config written"
    else
        echo "rknblock: files: existing config kept"
    fi
    echo "rknblock: files: rkn-extra-block and rkn-agent-collect installed"
}

phase_services() {
    # write_units создаёт условный drop-in (After=docker.service /
    # netfilter-persistent.service), не добавляя Wants и не трогая docker.service.
    /usr/local/sbin/rkn-extra-block write-units
    systemctl daemon-reload
    echo "rknblock: services: systemd reloaded"
    systemctl enable --now rkn-extra-block.timer
    echo "rknblock: services: rkn-extra-block.timer enabled"
    systemctl enable rkn-extra-block.service
    # A unit without [Install] makes `systemctl enable` a no-op that reports
    # "static": the timer is fine, but nothing restores the rules after a reboot.
    ENABLED_STATE=$(systemctl is-enabled rkn-extra-block.service 2>/dev/null || true)
    if [ "$ENABLED_STATE" != "enabled" ]; then
        echo "ERROR: rkn-extra-block.service is not enabled after install (state: ${ENABLED_STATE:-unknown})." >&2
        echo "       Boot restore would not run; check /etc/systemd/system/rkn-extra-block.service for [Install]." >&2
        exit 1
    fi
    echo "rknblock: services: boot restore enabled"
    systemctl enable --now rkn-extra-block-ensure.timer
    systemctl disable rkn-extra-block-ensure.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/multi-user.target.wants/rkn-extra-block-ensure.service 2>/dev/null || true
    echo "rknblock: services: jump reconcile timer enabled (ensure.service only via timer)"
    systemctl enable --now rkn-agent.timer
    echo "rknblock: services: rkn-agent.timer enabled"
}

phase_blocking() {
    # `on` verifies sets and iptables jumps; a zero-list install must fail
    # instead of reporting a working contour that blocks nothing.
    echo "rknblock: blocking: loading lists and applying rules"
    # Ядро (ensure_deps) не меняем: без ipset оно остановится само. Здесь
    # печатаем понятную причину заранее, чтобы установка не выглядела
    # «поставили и молча умерли».
    if ! command -v ipset >/dev/null 2>&1; then
        echo "ERROR: ipset is not installed; block lists cannot be loaded." >&2
        echo "       Install ipset (package ipset + module ip_set: 'modprobe ip_set')" >&2
        echo "       and re-run the install. Files and units are already in place." >&2
        exit 1
    fi
    if ! /usr/local/sbin/rkn-extra-block on; then
        echo "ERROR: rkn-extra-block could not start (empty C24Be lists or iptables rules not applied)" >&2
        /usr/local/sbin/rkn-extra-block status >&2 || true
        exit 1
    fi
    echo "rknblock: blocking: rules are on"
    # Статистике нужны LOG-правила: включаем журналирование (пересобирает цепочки).
    if ! /usr/local/sbin/rkn-extra-block log on; then
        echo "ERROR: rkn-extra-block logging could not be enabled; blocking rules were not verified" >&2
        /usr/local/sbin/rkn-extra-block status >&2 || true
        exit 1
    fi
    touch /var/log/rkn-scans.json
    echo "rknblock: blocking: logging enabled"
}

phase_verify() {
    echo "rknblock: verify: probing the live contour"
    # Строгая проверка: правила, позиции/единственность jump, backend/mode, наборы.
    if /usr/local/sbin/rkn-extra-block verify; then
        echo "rknblock: verify: live contour verified"
    else
        echo "ERROR: rkn-extra-block verify failed after install" >&2
        /usr/local/sbin/rkn-extra-block status >&2 || true
        exit 1
    fi
    rm -rf "$STAGE"
    echo "Готово. Управление: rkn-extra-block {on|off|status|verify|update} | log on|off | scan"
}

PHASE="${1:-all}"
case "$PHASE" in
    preflight) phase_preflight ;;
    packages) phase_packages ;;
    download) phase_download ;;
    files) phase_files ;;
    services) phase_services ;;
    blocking) phase_blocking ;;
    verify) phase_verify ;;
    all)
        phase_preflight
        phase_packages
        phase_download
        phase_files
        phase_services
        phase_blocking
        phase_verify
        ;;
    *)
        echo "ERROR: unknown phase: $PHASE" >&2
        exit 2
        ;;
esac
