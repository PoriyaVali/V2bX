#!/bin/bash

# ================================================================
# V2bX Install Script — DrMobile Fork
# Repo: https://github.com/PoriyaVali/V2bX
# ================================================================

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
plain='\033[0m'

cur_dir=$(pwd)

# Root check | بررسی دسترسی root
[[ $EUID -ne 0 ]] && echo -e "${red}Error | خطا:${plain} This script must be run as root! | این اسکریپت باید با دسترسی root اجرا شود!\n" && exit 1

# OS detection | تشخیص سیستم‌عامل
if [[ -f /etc/redhat-release ]]; then
    release="centos"
elif cat /etc/issue | grep -q -E -i "debian"; then
    release="debian"
elif cat /etc/issue | grep -q -E -i "ubuntu"; then
    release="ubuntu"
elif cat /etc/issue | grep -q -E -i "centos|red hat|redhat"; then
    release="centos"
elif cat /proc/version | grep -q -E -i "debian"; then
    release="debian"
elif cat /proc/version | grep -q -E -i "ubuntu"; then
    release="ubuntu"
elif cat /proc/version | grep -q -E -i "centos|red hat|redhat"; then
    release="centos"
elif cat /etc/issue | grep -q -E -i "alpine"; then
    release="alpine"
else
    echo -e "${red}Unsupported OS | سیستم‌عامل پشتیبانی نمی‌شود${plain}" && exit 1
fi

os_version=""
if [[ -f /etc/os-release ]]; then
    os_version=$(awk -F'[= ."]+' '/^VERSION_ID=/{print $2}' /etc/os-release)
fi
if [[ -z "$os_version" && -f /etc/lsb-release ]]; then
    os_version=$(awk -F'[= ."]+' '/^DISTRIB_RELEASE=/{print $2}' /etc/lsb-release)
fi

if [[ "$os_version" =~ ^[0-9]+$ ]]; then
    if [[ x"${release}" == x"centos" ]]; then
        if [[ ${os_version} -le 6 ]]; then
            echo -e "${red}CentOS 7+ required | نیاز به CentOS 7 یا بالاتر است${plain}" && exit 1
        fi
    elif [[ x"${release}" == x"ubuntu" ]]; then
        if [[ ${os_version} -lt 16 ]]; then
            echo -e "${red}Ubuntu 16+ required | نیاز به Ubuntu 16 یا بالاتر است${plain}" && exit 1
        fi
    elif [[ x"${release}" == x"debian" ]]; then
        if [[ ${os_version} -lt 8 ]]; then
            echo -e "${red}Debian 8+ required | نیاز به Debian 8 یا بالاتر است${plain}" && exit 1
        fi
    fi
fi

# Architecture detection | تشخیص معماری
arch=$(uname -m)
if [[ $arch == "x86_64" || $arch == "x64" || $arch == "amd64" ]]; then
    arch="linux-64"
elif [[ $arch == "aarch64" || $arch == "arm64" ]]; then
    arch="linux-arm64-v8a"
elif [[ $arch == "s390x" ]]; then
    arch="linux-s390x"
elif [[ $arch == "armv7l" ]]; then
    arch="linux-arm32-v7a"
elif [[ $arch == "armv6l" ]]; then
    arch="linux-arm32-v6"
elif [[ $arch == "armv5l" ]]; then
    arch="linux-arm32-v5"
elif [[ $arch == "riscv64" ]]; then
    arch="linux-riscv64"
else
    arch="linux-64"
    echo -e "${yellow}Architecture not detected, defaulting to amd64 | معماری شناسایی نشد، amd64 انتخاب شد${plain}"
fi

echo -e "Architecture | معماری: ${green}${arch}${plain}"

# ================================================================
# Install dependencies | نصب وابستگی‌ها
# ================================================================
install_base() {
    if [[ x"${release}" == x"centos" ]]; then
        yum install -y wget curl unzip tar socat gzip nftables
    elif [[ x"${release}" == x"alpine" ]]; then
        apk add --no-cache wget curl unzip tar socat gzip nftables
    else
        apt-get update -qq && apt-get install -y wget curl unzip tar socat gzip nftables
    fi
}

# ================================================================
# Get latest version from GitHub | دریافت آخرین نسخه از GitHub
# ================================================================
GITHUB_REPO="PoriyaVali/V2bX"

github_release_tag() {
    local response body
    release_tag_http_status="000"
    release_tag_name=""
    # Keep HTTP status separate: only a missing tag permits the v/no-v retry.
    # Network failures, rate limits and malformed responses must not select a
    # different release or stop the currently running service.
    response=$(curl -sSL --connect-timeout 10 --max-time 30 \
        -H 'Accept: application/vnd.github+json' -w $'\n%{http_code}' \
        "https://api.github.com/repos/${GITHUB_REPO}/releases/$1") || return 1
    release_tag_http_status="${response##*$'\n'}"
    [[ "$release_tag_http_status" == 200 ]] || return 1
    body="${response%$'\n'*}"
    release_tag_name=$(printf '%s' "$body" \
        | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' \
        | head -n 1 | sed -E 's/.*:[[:space:]]*"([^"]+)"/\1/')
    [[ "$release_tag_name" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]
}

get_version() {
    local requested="${1:-}" candidate
    local candidates=()
    last_version=""
    if [[ -n "$requested" ]]; then
        if ! [[ "$requested" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]; then
            echo -e "${red}Invalid version | شماره نسخه نامعتبر است: ${requested}${plain}" >&2
            return 1
        fi
        # Honor an exact published tag first, including older unprefixed tags.
        candidates+=("$requested")
        if [[ "$requested" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][a-zA-Z0-9._+-]+)?$ ]]; then
            if [[ "$requested" == v* ]]; then
                candidates+=("${requested#v}")
            else
                candidates+=("v${requested}")
            fi
        fi
        for candidate in "${candidates[@]}"; do
            if github_release_tag "tags/${candidate}"; then
                [[ "$release_tag_name" == "$candidate" ]] || break
                last_version="$release_tag_name"
                echo -e "Using version | استفاده از نسخه: ${green}${last_version}${plain}"
                return 0
            fi
            [[ "$release_tag_http_status" == 404 ]] || break
        done
    else
        echo -e "Checking latest version | بررسی آخرین نسخه..."
        if github_release_tag latest; then
            last_version="$release_tag_name"
            echo -e "Latest version | آخرین نسخه: ${green}${last_version}${plain}"
            return 0
        fi
    fi
    echo -e "${red}Failed to resolve release | دریافت نسخه از GitHub ناموفق بود: ${requested:-latest} (HTTP ${release_tag_http_status})${plain}" >&2
    echo -e "Please check: | بررسی کنید: https://github.com/${GITHUB_REPO}/releases" >&2
    return 1
}

# ================================================================
# Install TrustTunnel endpoint | نصب هستهٔ TrustTunnel
# ================================================================
# A trusttunnel node's certificate is obtained by setup_wizard, which the core
# runs with the --cert-type the PANEL sends. That is the right place for it -
# the panel decides per node - but it left the operator with nothing: pick
# letsencrypt in the panel with port 80 closed and the node simply never comes
# up, on a host where nothing says why.
#
# So this asks the panel what it decided and prepares what that choice needs. It
# never overrides the panel: an answer here that disagreed would be a second
# source of truth, which is exactly the bug the REALITY probe below was written
# to end.
trusttunnel_cert_prereqs() {
    local node_id="$1"
    local body cert_type acme_email

    body="$(curl -fsSL --max-time 10 \
        "${API_HOST%/}/api/v1/server/UniProxy/config?token=${API_KEY}&node_type=trusttunnel&node_id=${node_id}" \
        2>/dev/null || true)"

    if [[ -z "${body}" ]]; then
        echo -e "${yellow}Could not reach the panel to read this node's certificate mode.${plain}"
        echo -e "${yellow}نتوانستم نحوهٔ دریافت گواهی این نود را از پنل بخوانم.${plain}"
        echo -e "${yellow}If it is set to letsencrypt, port 80 must be reachable.${plain}"
        return 0
    fi

    # grep+sed rather than jq, to keep the installer dependency-free - the same
    # approach the REALITY probe uses.
    cert_type="$(printf '%s' "${body}" | grep -oE '"cert_type"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)"
    case "${cert_type}" in
        letsencrypt)
            acme_email="$(printf '%s' "${body}" | grep -oE '"acme_email"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)"
            echo -e "${green}Panel says: Let's Encrypt certificate | پنل می‌گوید: گواهی Let's Encrypt${plain}"
            if [[ -z "${acme_email//[[:space:]]/}" ]]; then
                # ACME refuses an account without one, and the failure surfaces
                # as the endpoint not starting rather than as a missing field.
                echo -e "${red}No ACME email set for this node in the panel — issuance will fail.${plain}"
                echo -e "${red}ایمیل ACME برای این نود در پنل تنظیم نشده — دریافت گواهی شکست می‌خورد.${plain}"
                return 1
            fi
            # Port 80 is not optional for the http-01 challenge, and a host
            # firewall closing it is the common cause of a node that configures
            # cleanly and never listens.
            echo -e "${yellow}Port 80 must be reachable for the ACME challenge | پورت ۸۰ باید باز باشد${plain}"
            if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
                ufw allow 80/tcp >/dev/null 2>&1 && \
                    echo -e "${green}Opened port 80 in ufw | پورت ۸۰ در ufw باز شد${plain}"
            elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
                firewall-cmd --permanent --add-port=80/tcp >/dev/null 2>&1 && \
                    firewall-cmd --reload >/dev/null 2>&1 && \
                    echo -e "${green}Opened port 80 in firewalld | پورت ۸۰ در firewalld باز شد${plain}"
            fi
            # Something already bound to 80 takes the challenge instead of the
            # endpoint, so say so now rather than after the failure.
            if command -v ss >/dev/null 2>&1 && ss -ltnH 2>/dev/null | grep -qE '[:.]80[[:space:]]'; then
                echo -e "${red}Something is already listening on port 80 — ACME will fail until it stops.${plain}"
                echo -e "${red}چیزی روی پورت ۸۰ در حال گوش‌دادن است — تا متوقف نشود گواهی گرفته نمی‌شود.${plain}"
            fi
            ;;
        provided)
            echo -e "${green}Panel says: certificate files provided | پنل می‌گوید: فایل گواهی از قبل موجود است${plain}"
            local chain key f
            chain="$(printf '%s' "${body}" | grep -oE '"cert_chain_path"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)"
            key="$(printf '%s' "${body}" | grep -oE '"cert_key_path"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)"
            if [[ -z "${chain//[[:space:]]/}" || -z "${key//[[:space:]]/}" ]]; then
                echo -e "${red}A certificate path is empty in the panel.${plain}" >&2
                return 1
            fi
            # Checked here because the endpoint reads them at startup, and a
            # missing file there is a node that dies immediately.
            for f in "${chain}" "${key}"; do
                if [[ ! -r "${f}" ]]; then
                    echo -e "${red}Not readable on this host: ${f}${plain}"
                    echo -e "${red}روی این سرور قابل خواندن نیست: ${f}${plain}"
                fi
            done
            ;;
        self-signed)
            echo -e "${green}Panel says: self-signed certificate | پنل می‌گوید: گواهی self-signed${plain}"
            # Worth saying plainly: this only works because the subscription
            # link carries skip_verification for such a node.
            echo -e "${yellow}Clients accept it only because the panel marks the node self-signed.${plain}"
            ;;
        *)
            # A missing or new mode must not silently become self-signed: the
            # panel's subscribers may require a publicly trusted certificate.
            # Do not echo the untrusted value or response (it may hold secrets).
            echo -e "${red}Invalid TrustTunnel certificate mode in the panel; choose self-signed, letsencrypt or provided.${plain}" >&2
            return 1
            ;;
    esac
}

# The trusttunnel core spawns these two binaries; they are not part of V2bX and
# nothing else installs them. Fetched only when that core is actually chosen, so
# an operator who never uses it pays nothing.
install_trusttunnel_bins() {
    local tt_repo="PoriyaVali/TrustTunnel"
    local tt_marker="/usr/local/V2bX/.trusttunnel_version"
    local tt_version tt_stage tt_binary tt_tmp
    tt_version=$(curl -fsSL --connect-timeout 10 --max-time 15 "https://api.github.com/repos/${tt_repo}/releases/latest" \
        | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' \
        | head -n 1 | sed -E 's/.*:[[:space:]]*"([^"]+)"/\1/' || true)
    if ! [[ "${tt_version}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]; then
        echo -e "${red}Could not find a TrustTunnel release | نسخه‌ای پیدا نشد${plain}"
        # An existing install still works; only a first install is fatal.
        [[ -x /usr/local/V2bX/trusttunnel_endpoint && -x /usr/local/V2bX/setup_wizard ]] && return 0
        return 1
    fi

    # Compare versions rather than merely checking the files exist. Skipping on
    # presence alone left a node running whatever endpoint it first received -
    # including one with a fix it needed - because nothing ever replaced it.
    if [[ -x /usr/local/V2bX/trusttunnel_endpoint && -x /usr/local/V2bX/setup_wizard \
          && -f "${tt_marker}" && "$(cat "${tt_marker}")" == "${tt_version}" ]]; then
        echo -e "${green}TrustTunnel ${tt_version} already installed | از قبل نصب است${plain}"
        return 0
    fi

    echo -e "${green}Installing TrustTunnel endpoint ${tt_version} | در حال نصب هستهٔ TrustTunnel...${plain}"
    tt_stage=$(mktemp -d /tmp/v2bx-trusttunnel.XXXXXX) || return 1
    local tt_url="https://github.com/${tt_repo}/releases/download/${tt_version}/TrustTunnel-${arch}.zip"
    echo -e "Downloading | دانلود: ${tt_url}"
    if ! wget -nv --show-progress -O "${tt_stage}/TrustTunnel.zip" "${tt_url}"; then
        rm -rf -- "${tt_stage}"
        echo -e "${red}TrustTunnel download failed | دانلود ناموفق${plain}"
        echo -e "  ${yellow}This architecture may not be published yet | شاید برای این معماری منتشر نشده${plain}"
        return 1
    fi

    if ! unzip -tq "${tt_stage}/TrustTunnel.zip" ||
       ! unzip -q "${tt_stage}/TrustTunnel.zip" -d "${tt_stage}/unpacked"; then
        rm -rf -- "${tt_stage}"
        echo -e "${red}Invalid TrustTunnel archive | فایل انتشار نامعتبر است${plain}"
        return 1
    fi

    for tt_binary in trusttunnel_endpoint setup_wizard; do
        if [[ ! -f "${tt_stage}/unpacked/${tt_binary}" || ! -s "${tt_stage}/unpacked/${tt_binary}" || -L "${tt_stage}/unpacked/${tt_binary}" ]] ||
           ! chmod 0755 "${tt_stage}/unpacked/${tt_binary}"; then
            rm -rf -- "${tt_stage}"
            echo -e "${red}Missing or invalid TrustTunnel binary: ${tt_binary}${plain}"
            return 1
        fi
    done

    mkdir -p /usr/local/V2bX || { rm -rf -- "${tt_stage}"; return 1; }
    for tt_binary in trusttunnel_endpoint setup_wizard; do
        tt_tmp=$(mktemp "/usr/local/V2bX/.${tt_binary}.new.XXXXXX") || { rm -rf -- "${tt_stage}"; return 1; }
        if ! cp -p -- "${tt_stage}/unpacked/${tt_binary}" "${tt_tmp}" ||
           ! mv -f -- "${tt_tmp}" "/usr/local/V2bX/${tt_binary}"; then
            rm -f -- "${tt_tmp}"
            rm -rf -- "${tt_stage}"
            return 1
        fi
    done
    rm -rf -- "${tt_stage}"
    printf '%s\n' "${tt_version}" > "${tt_marker}" || return 1

    echo -e "${green}TrustTunnel endpoint installed | نصب شد: $(/usr/local/V2bX/trusttunnel_endpoint --version 2>/dev/null || echo unknown)${plain}"
}

# ================================================================
# Install V2bX | نصب V2bX
# ================================================================
# Stage an endpoint refresh without touching the running installation. An
# unavailable version API may keep a complete existing pair; a failed download
# or invalid new pair must abort the update before its stop boundary.
stage_trusttunnel_bins() {
    local tt_stage="$1" tt_repo="PoriyaVali/TrustTunnel" tt_version tt_binary
    tt_version=$(curl -fsSL --connect-timeout 10 --max-time 15 "https://api.github.com/repos/${tt_repo}/releases/latest" \
        | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' \
        | head -n 1 | sed -E 's/.*:[[:space:]]*"([^"]+)"/\1/' || true)
    if ! [[ "${tt_version}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]; then
        echo -e "${yellow}TrustTunnel release lookup failed; keeping the installed endpoint.${plain}" >&2
        [[ -x /usr/local/V2bX/trusttunnel_endpoint && -x /usr/local/V2bX/setup_wizard ]]
        return $?
    fi
    if [[ -x /usr/local/V2bX/trusttunnel_endpoint && -x /usr/local/V2bX/setup_wizard &&
          -f /usr/local/V2bX/.trusttunnel_version &&
          "$(cat /usr/local/V2bX/.trusttunnel_version)" == "${tt_version}" ]]; then
        return 0
    fi
    mkdir -p "${tt_stage}" || return 1
    wget -nv --show-progress -O "${tt_stage}/TrustTunnel.zip" \
        "https://github.com/${tt_repo}/releases/download/${tt_version}/TrustTunnel-${arch}.zip" || return 1
    unzip -tq "${tt_stage}/TrustTunnel.zip" &&
        unzip -q "${tt_stage}/TrustTunnel.zip" -d "${tt_stage}/unpacked" || return 1
    for tt_binary in trusttunnel_endpoint setup_wizard; do
        [[ -f "${tt_stage}/unpacked/${tt_binary}" && -s "${tt_stage}/unpacked/${tt_binary}" &&
           ! -L "${tt_stage}/unpacked/${tt_binary}" ]] &&
            chmod 0755 "${tt_stage}/unpacked/${tt_binary}" || return 1
    done
    "${tt_stage}/unpacked/trusttunnel_endpoint" --version >/dev/null || return 1
    printf '%s\n' "${tt_version}" > "${tt_stage}/unpacked/.trusttunnel_version" || return 1
}

v2bx_service() {
    if [[ x"${release}" == x"alpine" ]]; then
        rc-service V2bX "$1"
    else
        systemctl "$1" V2bX
    fi
}

v2bx_service_pid() {
    local service_pid
    if [[ x"${release}" == x"alpine" ]]; then
        rc-service V2bX status >/dev/null 2>&1 || return 1
        [[ -r /run/V2bX.pid ]] || return 1
        read -r service_pid < /run/V2bX.pid
    else
        systemctl is-active --quiet V2bX || return 1
        # Avoid --value: the installer also supports older systemd versions.
        service_pid=$(systemctl show -p MainPID V2bX) || return 1
        [[ "${service_pid}" == MainPID=* ]] || return 1
        service_pid="${service_pid#MainPID=}"
    fi
    [[ "${service_pid}" =~ ^[1-9][0-9]*$ ]] && kill -0 "${service_pid}" 2>/dev/null || return 1
    printf '%s\n' "${service_pid}"
}

# A successful Type=simple start command can precede an exec/config failure.
# Observe one live PID for five seconds, allowing at most twenty seconds for
# startup. Restarting/flapping or immediately dying processes cannot commit.
# This proves local process stability, not remote panel/node reachability.
v2bx_wait_healthy() {
    local health_pid="" health_previous="" health_stable=0 health_attempt
    for ((health_attempt = 0; health_attempt <= 20; health_attempt++)); do
        health_pid=$(v2bx_service_pid) || health_pid=""
        if [[ -n "${health_pid}" && "${health_pid}" == "${health_previous}" ]]; then
            ((health_stable += 1))
        else
            health_stable=0
        fi
        [[ "${health_stable}" -lt 5 ]] || return 0
        health_previous="${health_pid}"
        [[ "${health_attempt}" == 20 ]] || sleep 1
    done
    echo -e "${red}V2bX did not remain healthy after startup | سرویس پس از راه‌اندازی پایدار نماند${plain}" >&2
    return 1
}

install_V2bX() (
    echo -e "${green}Installing V2bX | در حال نصب V2bX...${plain}"

    local install_stage install_tmp="" install_backup=""
    local install_stopped=false install_committed=false install_success=false
    local install_start_attempted=false install_recovery_failed=false install_unit=""
    local install_refresh_endpoint="${1:-false}"
    local -a install_targets=() install_present=() install_sources=()
    install_stage=$(mktemp -d /tmp/v2bx-install.XXXXXX) || return 1

    # Snapshot every changed file, including endpoint binaries and service unit.
    # The backup lives on disk until BOTH start and stability checks succeed.
    install_snapshot() {
        local target="$1" index="${#install_targets[@]}"
        [[ ! -d "${target}" ]] || return 1
        install_targets+=("${target}")
        if [[ -e "${target}" || -L "${target}" ]]; then
            install_present+=(true)
            cp -a -- "${target}" "${install_backup}/${index}" || return 1
        else
            install_present+=(false)
        fi
        printf '%s\n' "${target}" >> "${install_backup}/paths" || return 1
    }
    install_replace() {
        local source="$1" target="$2"
        install_tmp=$(mktemp /usr/local/V2bX/.V2bX.new.XXXXXX) || return 1
        cp -p -- "${source}" "${install_tmp}" && mv -f -- "${install_tmp}" "${target}" || return 1
        install_tmp=""
    }
    install_restore() {
        local index target restore_tmp
        for ((index = ${#install_targets[@]} - 1; index >= 0; index--)); do
            target="${install_targets[index]}"
            if [[ "${install_present[index]}" == true ]]; then
                restore_tmp=$(mktemp "${target}.restore.XXXXXX") || return 1
                # BusyBox cp (Alpine) does not require GNU long options.
                if ! rm -f -- "${restore_tmp}" ||
                   ! cp -a -- "${install_backup}/${index}" "${restore_tmp}" ||
                   ! mv -f -- "${restore_tmp}" "${target}"; then
                    rm -f -- "${restore_tmp}"
                    return 1
                fi
            else
                rm -f -- "${target}" || return 1
            fi
        done
        if [[ x"${release}" != x"alpine" ]]; then
            systemctl daemon-reload || return 1
        fi
    }
    trap '
        install_status=$?
        if [[ "${install_success}" != true ]]; then
            if [[ "${install_committed}" == true ]]; then
                if [[ "${install_start_attempted}" == true ]]; then
                    v2bx_service stop || install_recovery_failed=true
                fi
                if [[ "${install_recovery_failed}" != true ]]; then
                    install_restore || install_recovery_failed=true
                fi
            fi
            if [[ "${install_stopped}" == true && "${install_recovery_failed}" != true ]]; then
                v2bx_service start && v2bx_wait_healthy || install_recovery_failed=true
            fi
        fi
        [[ -z "${install_tmp}" ]] || rm -f -- "${install_tmp}"
        if [[ "${install_recovery_failed}" == true ]]; then
            echo -e "${red}Recovery failed; backups retained at ${install_backup}${plain}" >&2
            install_status=1
        elif [[ -n "${install_backup}" ]]; then
            rm -rf -- "${install_backup}"
        fi
        rm -rf -- "${install_stage}"
        exit "${install_status}"
    ' EXIT

    local install_url="https://github.com/${GITHUB_REPO}/releases/download/${last_version}/V2bX-${arch}.zip"
    echo -e "Downloading | دانلود: ${install_url}"
    if ! wget -nv --show-progress -O "${install_stage}/V2bX.zip" "${install_url}"; then
        echo -e "${red}Download failed | دانلود ناموفق بود${plain}" >&2
        return 1
    fi
    if ! unzip -tq "${install_stage}/V2bX.zip" ||
       ! unzip -q "${install_stage}/V2bX.zip" -d "${install_stage}/unpacked"; then
        echo -e "${red}Invalid release archive | فایل انتشار نامعتبر است${plain}" >&2
        return 1
    fi
    if [[ ! -f "${install_stage}/unpacked/V2bX" ]] ||
       ! chmod 0755 "${install_stage}/unpacked/V2bX" ||
       ! "${install_stage}/unpacked/V2bX" version >/dev/null; then
        echo -e "${red}Release binary validation failed | بررسی فایل اجرایی ناموفق بود${plain}" >&2
        return 1
    fi

    if [[ "${install_refresh_endpoint}" == true && -x /usr/local/V2bX/trusttunnel_endpoint ]]; then
        stage_trusttunnel_bins "${install_stage}/endpoint" || return 1
    fi

    mkdir -p /etc/V2bX /usr/local/V2bX || return 1
    install_backup=$(mktemp -d /usr/local/V2bX/.V2bX.rollback.XXXXXX) || return 1
    local install_file
    for install_file in "${install_stage}/unpacked/"*; do
        [[ -e "${install_file}" ]] || continue
        [[ -f "${install_file}" && ! -L "${install_file}" ]] || return 1
        install_sources+=("${install_file}")
        install_snapshot "/usr/local/V2bX/${install_file##*/}" || return 1
    done
    if [[ -f "${install_stage}/endpoint/unpacked/.trusttunnel_version" ]]; then
        for install_file in trusttunnel_endpoint setup_wizard .trusttunnel_version; do
            install_sources+=("${install_stage}/endpoint/unpacked/${install_file}")
            install_snapshot "/usr/local/V2bX/${install_file}" || return 1
        done
    fi
    for install_file in config.json dns.json route.json; do
        if [[ ! -f /etc/V2bX/${install_file} && -f "${install_stage}/unpacked/${install_file}" ]]; then
            install_snapshot "/etc/V2bX/${install_file}" || return 1
        fi
    done
    install_snapshot /usr/bin/V2bX && install_snapshot /usr/bin/v2bx || return 1
    if [[ x"${release}" == x"alpine" ]]; then
        install_unit=/etc/init.d/V2bX
    else
        install_unit=/etc/systemd/system/V2bX.service
    fi
    install_snapshot "${install_unit}" || return 1

    # Download, archive checks and executable checks have all succeeded.
    if [[ x"${release}" == x"alpine" ]]; then
        if rc-service V2bX status >/dev/null 2>&1; then
            install_stopped=true
            v2bx_service stop || return 1
        fi
    elif systemctl is-active --quiet V2bX 2>/dev/null; then
        install_stopped=true
        v2bx_service stop || return 1
    fi

    # Same-filesystem renames avoid truncated executable and data replacements.
    install_committed=true
    for install_file in "${install_sources[@]}"; do
        install_replace "${install_file}" "/usr/local/V2bX/${install_file##*/}" || return 1
    done
    ln -sf /usr/local/V2bX/V2bX /usr/bin/V2bX || return 1
    ln -sf /usr/local/V2bX/V2bX /usr/bin/v2bx || return 1

    for install_file in config.json dns.json route.json; do
        if [[ ! -f /etc/V2bX/${install_file} && -f /usr/local/V2bX/${install_file} ]]; then
            cp /usr/local/V2bX/${install_file} /etc/V2bX/${install_file} || return 1
            echo -e "Created config | فایل تنظیمات ایجاد شد: /etc/V2bX/${install_file}"
        fi
    done
    if [[ x"${release}" == x"alpine" ]]; then
        setup_openrc || return 1
    else
        setup_systemd || return 1
    fi

    if [[ "${install_stopped}" == true ]]; then
        install_start_attempted=true
        v2bx_service start && v2bx_wait_healthy || return 1
    fi
    install_success=true
    echo -e "${green}V2bX ${last_version} installed successfully! | V2bX ${last_version} با موفقیت نصب شد!${plain}"
    echo -e ""
    echo -e "Edit config | ویرایش تنظیمات: ${yellow}nano /etc/V2bX/config.json${plain}"
    echo -e "Start service | راه‌اندازی: ${yellow}V2bX start${plain}"
    echo -e "View logs | مشاهده لاگ: ${yellow}V2bX log${plain}"
)

setup_systemd() {
    cat > /etc/systemd/system/V2bX.service << EOF
[Unit]
Description=V2bX Service
After=network.target nss-lookup.target

[Service]
User=root
WorkingDirectory=/usr/local/V2bX
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=/usr/local/V2bX/V2bX server -c /etc/V2bX/config.json
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    [[ $? -eq 0 ]] || return 1
    systemctl daemon-reload || return 1
    systemctl enable V2bX || return 1
    echo -e "${green}Systemd service configured | سرویس systemd پیکربندی شد${plain}"
}

setup_openrc() {
    cat > /etc/init.d/V2bX << EOF
#!/sbin/openrc-run
name="V2bX"
description="V2bX Service"
command="/usr/local/V2bX/V2bX"
command_args="server -c /etc/V2bX/config.json"
command_background=true
pidfile="/run/V2bX.pid"
EOF
    [[ $? -eq 0 ]] || return 1
    chmod +x /etc/init.d/V2bX || return 1
    rc-update add V2bX default || return 1
    echo -e "${green}OpenRC service configured | سرویس OpenRC پیکربندی شد${plain}"
}

# ================================================================
# Update V2bX | به‌روزرسانی V2bX
# ================================================================
# The attack shield needs the nft command; nodes installed before it existed
# get it on their next update. A failure only leaves the shield off.
ensure_nftables() {
    command -v nft &>/dev/null && return 0
    if [[ x"${release}" == x"centos" ]]; then
        yum install -y nftables >/dev/null 2>&1
    elif [[ x"${release}" == x"alpine" ]]; then
        apk add --no-cache nftables >/dev/null 2>&1
    else
        apt-get update -qq >/dev/null 2>&1 && apt-get install -y nftables >/dev/null 2>&1
    fi
    command -v nft &>/dev/null || echo -e "${yellow}nftables could not be installed; the attack shield stays off | نصب nftables نشد؛ سپر حمله خاموش می‌ماند${plain}"
}

update_V2bX() {
    echo -e "${green}Updating V2bX | در حال به‌روزرسانی V2bX...${plain}"
    ensure_nftables
    get_version "$1" || return 1
    # Include an endpoint refresh in the SAME rollback/start boundary.
    # Preserve an inactive service rather than unconditionally starting it.
    install_V2bX true || return 1
    show_status
}

# ================================================================
# Uninstall V2bX | حذف V2bX
# ================================================================
uninstall_V2bX() {
    echo -e "${yellow}Are you sure you want to uninstall V2bX? | آیا مطمئنید که می‌خواهید V2bX را حذف کنید؟ [y/n]${plain}"
    read -r answer
    if [[ "${answer,,}" != "y" ]]; then
        echo -e "Cancelled | لغو شد"
        return
    fi
    if [[ x"${release}" == x"alpine" ]]; then
        rc-service V2bX stop 2>/dev/null
        rc-update del V2bX 2>/dev/null
        rm -f /etc/init.d/V2bX
    else
        systemctl stop V2bX 2>/dev/null
        systemctl disable V2bX 2>/dev/null
        rm -f /etc/systemd/system/V2bX.service
        systemctl daemon-reload
        systemctl reset-failed
    fi
    # The service removes its shield rules when it stops; this covers a
    # process that was killed instead.
    command -v nft &>/dev/null && nft delete table inet v2bx_shield 2>/dev/null
    rm -rf /usr/local/V2bX
    rm -f /usr/bin/V2bX /usr/bin/v2bx
    echo -e "${green}V2bX uninstalled. Config preserved at /etc/V2bX/ | V2bX حذف شد. تنظیمات در /etc/V2bX/ باقی است${plain}"
}

# ================================================================
# Config wizard | راهنمای ساخت config
# ================================================================
generate_config() {
	# The current binary obtains node type, TLS mode and hostname from the panel
	# and validates JSON before replacing the config. Keep the manual wizard for
	# older binaries and explicit expert setups.
	if [[ "${V2BX_MANUAL_WIZARD:-0}" != "1" ]] && [[ -x /usr/local/V2bX/V2bX ]] &&
	   /usr/local/V2bX/V2bX configure --help 2>/dev/null | grep -F -- '--guided' >/dev/null; then
	    /usr/local/V2bX/V2bX configure --guided --output /etc/V2bX/config.json || return $?
	    if grep -qE '"Type"[[:space:]]*:[[:space:]]*"trusttunnel"' /etc/V2bX/config.json; then
	        install_trusttunnel_bins || return $?
	    fi
	    echo -e "${green}Restart to apply | اعمال تغییرات: v2bx restart${plain}"
	    return 0
	fi
    json_escape() {
        local s="$1"
        s="${s//\\/\\\\}"
        s="${s//\"/\\\"}"
        s="${s//$'\t'/\\t}"
        s="${s//$'\r'/\\r}"
        s="${s//$'\n'/\\n}"
        printf '%s' "$s"
    }

    echo -e "${green}V2bX Config Wizard | راهنمای ساخت تنظیمات${plain}"
    echo -e "${yellow}Config will be saved to /etc/V2bX/config.json${plain}"
    echo -e "${yellow}Old config backed up to /etc/V2bX/config.json.bak${plain}"
    echo ""

    # NOTE: the core is chosen PER NODE inside the loop below, so one config can
    # mix cores (e.g. a sing anytls node + an mdns node + an xray vless node).
    # Each distinct core is added to the "Cores" array once (deduplicated).

    # ── Panel API (shared for all nodes — same panel, different IDs) ──
    read -rp "Panel URL (e.g. https://panel.example.com): " API_HOST
    read -rsp "API Key: " API_KEY
    echo ""

    # ── Blocked countries (core-level, applies to all nodes) ──────
    read -rp "Block countries (comma separated, e.g. ir,cn) [default: ir, 'none' to disable]: " BLOCKED
    BLOCKED="${BLOCKED:-ir}"
    if [[ "${BLOCKED,,}" == "none" ]]; then
        BLOCKED_JSON=""
    else
        BLOCKED_JSON=""
        IFS=',' read -ra _b_items <<< "${BLOCKED// /}"
        for _b in "${_b_items[@]}"; do
            [[ -z "${_b}" ]] && continue
            [[ -n "${BLOCKED_JSON}" ]] && BLOCKED_JSON="${BLOCKED_JSON}, "
            BLOCKED_JSON="${BLOCKED_JSON}\"$(json_escape "${_b}")\""
        done
    fi

    # ── Log level ─────────────────────────────────────────────────
    # LOG_LEVEL controls V2bX's own operational logs (user reports, limits…).
    read -rp "V2bX log level (debug/info/warn/error) [default: info]: " LOG_LEVEL
    LOG_LEVEL="${LOG_LEVEL:-info}"
    # Core (sing/xray) logs every connection at info → floods the journal.
    # Default the core to warn; set it equal to LOG_LEVEL only for debugging.
    read -rp "Core connection-log level [default: warn]: " CORE_LOG_LEVEL
    CORE_LOG_LEVEL="${CORE_LOG_LEVEL:-warn}"

    # ── Multiplexing (smux) — vmess/vless/trojan/shadowsocks only ─
    echo -e "Enable multiplexing (smux)? | فعال کردن مالتی‌پلکس؟"
    echo -e "  ${yellow}Works on: vmess, vless, trojan, shadowsocks${plain}"
    echo -e "  ${yellow}anytls/hysteria2 have built-in mux — not needed${plain}"
    read -rp "Enable? [y/N]: " mux_choice
    if [[ "${mux_choice,,}" == "y" ]]; then
        MULTIPLEX_BLOCK=",
        \"MultiplexConfig\": {
          \"Enable\": true,
          \"Padding\": false,
          \"Brutal\": { \"Enable\": false, \"UpMbps\": 0, \"DownMbps\": 0 }
        }"
    else
        MULTIPLEX_BLOCK=""
    fi

    # ── Core-block builder (sets CB for a given core type) ────────
    build_core_block() {
        local core_log_esc
        core_log_esc="$(json_escape "${CORE_LOG_LEVEL}")"
        case "$1" in
            sing)
                local BLOCKED_FIELD=""
                if [[ -n "${BLOCKED_JSON}" ]]; then
                    BLOCKED_FIELD=",
      \"BlockedCountries\": [${BLOCKED_JSON}]"
                fi
                CB="{
      \"Type\": \"sing\",
      \"Log\": { \"Level\": \"${core_log_esc}\", \"Timestamp\": true },
      \"NTP\": { \"Enable\": false, \"Server\": \"time.apple.com\", \"ServerPort\": 0 },
      \"OriginalPath\": \"/etc/V2bX/sing_origin.json\"${BLOCKED_FIELD}
    }" ;;
            xray)
                CB="{
      \"Type\": \"xray\",
      \"Log\": { \"Level\": \"${core_log_esc}\" }
    }" ;;
            mdns)
                # mdns core takes no core-level config; every param (domain, UDP
                # port, encryption, node secret) is delivered per-node by the panel.
                CB="{
      \"Type\": \"mdns\"
    }" ;;
            trusttunnel)
                # Same as mdns: no core-level config. The endpoint is a separate
                # binary whose settings are generated per node from what the
                # panel sends, so there is nothing to put here.
                CB="{
      \"Type\": \"trusttunnel\"
    }" ;;
            *)
                CB="{
      \"Type\": \"hysteria2\"
    }" ;;
        esac
    }

    # ── Node loop — each node picks its own CORE, type, domain & cert ──
    NODES_BLOCK=""
    CORES_BLOCK=""
    CORES_SEEN=" "
    NODE_NUM=0
    while true; do
        NODE_NUM=$((NODE_NUM + 1))
        echo ""
        echo -e "${green}━━━ Node ${NODE_NUM} | نود ${NODE_NUM} ━━━${plain}"

        while true; do
            read -rp "Node ID: " NODE_ID || return 1
            if [[ "${NODE_ID}" =~ ^[1-9][0-9]*$ ]]; then
                break
            fi
            echo -e "${red}Node ID must be a positive integer | شناسه نود باید عدد صحیح مثبت باشد${plain}"
        done

        # ── Core for THIS node ────────────────────────────────────
        echo -e "Core for this node | هستهٔ این نود:"
        echo -e "  ${green}1.${plain} sing  (recommended | پیشنهادی)"
        echo -e "  ${green}2.${plain} xray"
        echo -e "  ${green}3.${plain} hysteria2"
        echo -e "  ${green}4.${plain} mdns  (DNS-tunnel anti-censorship | تونل DNS ضدسانسور)"
        echo -e "  ${green}5.${plain} trusttunnel  (HTTP/2-3 tunnel | تونل HTTP/2-3)"
        read -rp "Core [1-5, default=1]: " core_choice
        case "${core_choice}" in
            2) CORE_TYPE="xray" ;;
            3) CORE_TYPE="hysteria2" ;;
            4) CORE_TYPE="mdns" ;;
            5) CORE_TYPE="trusttunnel" ;;
            *) CORE_TYPE="sing" ;;
        esac

        # Add this core to the "Cores" array once (V2bX keys cores by Type, so a
        # duplicate would collide — one block per distinct core is enough; every
        # node of that core references it by "Core": "<type>").
        if [[ "${CORES_SEEN}" != *" ${CORE_TYPE} "* ]]; then
            build_core_block "${CORE_TYPE}"
            if [[ -n "${CORES_BLOCK}" ]]; then
                CORES_BLOCK="${CORES_BLOCK},
    ${CB}"
            else
                CORES_BLOCK="    ${CB}"
            fi
            CORES_SEEN="${CORES_SEEN}${CORE_TYPE} "
        fi

        # ── Node type — the menu depends on the chosen core ───────
        if [[ "${CORE_TYPE}" == "mdns" ]]; then
            NODE_TYPE="mdns"
            echo -e "Node type | نوع نود: ${yellow}mdns${plain}"
        elif [[ "${CORE_TYPE}" == "trusttunnel" ]]; then
            NODE_TYPE="trusttunnel"
            echo -e "Node type | نوع نود: ${yellow}trusttunnel${plain}"
            install_trusttunnel_bins || {
                echo -e "${red}The node will not start without these binaries | نود بدون این باینری‌ها بالا نمی‌آید${plain}"
            }
            trusttunnel_cert_prereqs "${NODE_ID}" || return $?
        elif [[ "${CORE_TYPE}" == "hysteria2" ]]; then
            NODE_TYPE="hysteria2"
            echo -e "Node type | نوع نود: ${yellow}hysteria2${plain}"
        elif [[ "${CORE_TYPE}" == "xray" ]]; then
            echo -e "Node type | نوع نود:"
            echo -e "  ${green}1.${plain} vless"
            echo -e "  ${green}2.${plain} vmess"
            echo -e "  ${green}3.${plain} trojan"
            echo -e "  ${green}4.${plain} shadowsocks"
            read -rp "Node type [1-4, default=1]: " node_choice
            case "${node_choice}" in
                2) NODE_TYPE="vmess" ;;
                3) NODE_TYPE="trojan" ;;
                4) NODE_TYPE="shadowsocks" ;;
                *) NODE_TYPE="vless" ;;
            esac
        else
            echo -e "Node type | نوع نود:"
            echo -e "  ${green}1.${plain} anytls"
            echo -e "  ${green}2.${plain} vmess"
            echo -e "  ${green}3.${plain} vless"
            echo -e "  ${green}4.${plain} trojan"
            echo -e "  ${green}5.${plain} shadowsocks"
            echo -e "  ${green}6.${plain} hysteria2"
            read -rp "Node type [1-6, default=1]: " node_choice
            case "${node_choice}" in
                2) NODE_TYPE="vmess" ;;
                3) NODE_TYPE="vless" ;;
                4) NODE_TYPE="trojan" ;;
                5) NODE_TYPE="shadowsocks" ;;
                6) NODE_TYPE="hysteria2" ;;
                *) NODE_TYPE="anytls" ;;
            esac
        fi

        # "::" = dual-stack (IPv4+IPv6). Use 0.0.0.0 to force IPv4-only.
        read -rp "Listen IP [default: :: (IPv4+IPv6), or 0.0.0.0 for IPv4-only]: " LISTEN_IP
        LISTEN_IP="${LISTEN_IP:-::}"

        # REALITY needs no certificate at all: the node relays an
        # unauthenticated handshake to the borrowed site, so it never presents a
        # certificate of its own and the Reality branch in core/sing never looks
        # at CertConfig. Asking for a domain here would send the operator through
        # an ACME issuance (open port 80, or a DNS API token) for a file nothing
        # reads - and that request can fail, making a perfectly good node look
        # broken. Only offered for the types that can actually carry it.
        # Whether this node is REALITY is not the operator's to remember - the
        # panel already knows, as tls=2. Asking here made it a second source of
        # truth, and the two drifted: answer "no" for a REALITY node and the
        # wizard sends you through an ACME issuance for a certificate the node
        # never reads; answer "yes" for a plain-TLS node and it skips the cert
        # that node cannot start without. Both happened, in one run.
        #
        # So ask the panel instead. The node's config endpoint returns the same
        # tls the running node reads (api/panel/node.go keys REALITY off exactly
        # this field), so the wizard and the node can no longer disagree. The
        # manual prompt stays as a fallback for when the panel cannot be reached
        # at setup time - an unreachable panel must not block a node from being
        # configured.
        NODE_REALITY="n"
        NODE_NO_TLS="n"
        if [[ "${NODE_TYPE}" == "anytls" || "${NODE_TYPE}" == "vless" ]]; then
            node_tls=""
            probe_url="${API_HOST%/}/api/v1/server/UniProxy/config?token=${API_KEY}&node_type=${NODE_TYPE}&node_id=${NODE_ID}"
            probe_body="$(curl -fsSL --max-time 10 "${probe_url}" 2>/dev/null || true)"
            if [[ -n "${probe_body}" ]]; then
                # Match "tls": N tolerating spaces; grep+sed keeps this dependency
                # free (no jq), and a body with no tls field leaves node_tls empty.
                node_tls="$(printf '%s' "${probe_body}" | grep -oE '"tls"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | grep -oE '[0-9]+$' || true)"
            fi

            case "${node_tls}" in
                2)
                    NODE_REALITY="y"
                    echo -e "${green}Panel says this node is REALITY (tls=2) — no certificate needed.${plain}"
                    echo -e "${green}پنل می‌گوید این نود REALITY است (tls=2) — نیازی به گواهی نیست.${plain}"
                    ;;
                0)
                    if [[ "${NODE_TYPE}" == "vless" ]]; then
                        NODE_NO_TLS="y"
                        echo -e "${green}Panel says this VLESS node does not use TLS (tls=0) — no certificate needed.${plain}"
                        echo -e "${green}پنل می‌گوید این نود VLESS بدون TLS است (tls=0) — نیازی به گواهی نیست.${plain}"
                    else
                        NODE_REALITY="n"
                        echo -e "${green}Panel says this node uses plain TLS (tls=${node_tls}) — a certificate is required.${plain}"
                        echo -e "${green}پنل می‌گوید این نود TLS معمولی است (tls=${node_tls}) — گواهی لازم است.${plain}"
                    fi
                    ;;
                1)
                    NODE_REALITY="n"
                    echo -e "${green}Panel says this node uses plain TLS (tls=${node_tls}) — a certificate is required.${plain}"
                    echo -e "${green}پنل می‌گوید این نود TLS معمولی است (tls=${node_tls}) — گواهی لازم است.${plain}"
                    ;;
                *)
                    # Panel unreachable or gave no tls — fall back to asking, but
                    # say why, so the operator knows this is the unverified path.
                    echo -e "${yellow}Could not read this node's TLS mode from the panel; please answer manually.${plain}"
                    echo -e "${yellow}نتوانستم نوع TLS این نود را از پنل بخوانم؛ لطفاً دستی پاسخ دهید.${plain}"
                    echo -e "Is this node REALITY? | این نود REALITY است؟"
                    echo -e "  ${yellow}Answer yes only if the panel has tls=2 for this node${plain}"
                    echo -e "  ${yellow}فقط اگر در پنل برای این نود tls=2 تنظیم شده${plain}"
                    read -rp "REALITY? [y/N]: " reality_choice
                    case "${reality_choice}" in
                        y|Y|yes|YES) NODE_REALITY="y" ;;
                        *) NODE_REALITY="n" ;;
                    esac
                    ;;
            esac
        fi

        # TLS cert — each TLS node type (anytls/vmess/vless/trojan, on sing or
        # xray) gets its own domain → own cert files. ss/mdns skip
        # it, and so does a REALITY or plaintext VLESS node. trusttunnel skips
        # it too: its endpoint obtains its own certificate from what the panel sends.
        NODE_CERT_BLOCK=""
        if [[ "${NODE_REALITY}" == "y" || "${NODE_NO_TLS}" == "y" ]]; then
            # CertMode "none" leaves tls.Enabled false, which is exactly right
            # here: the Reality branch builds its own TLS options and never
            # consults this block, and plaintext VLESS needs no certificate.
            if [[ "${NODE_REALITY}" == "y" ]]; then
                echo -e "${green}REALITY node — skipping certificate setup (none is needed)${plain}"
            else
                echo -e "${green}Plaintext VLESS node — skipping certificate setup (none is needed)${plain}"
            fi
            CERT_MODE="none"
            NODE_CERT_BLOCK=",
        \"CertConfig\": {
          \"CertMode\": \"none\",
          \"RejectUnknownSni\": false,
          \"CertDomain\": \"\",
          \"CertFile\": \"\",
          \"KeyFile\": \"\"
        }"
        elif [[ "${NODE_TYPE}" == "anytls" || "${NODE_TYPE}" == "vmess" || "${NODE_TYPE}" == "vless" || "${NODE_TYPE}" == "trojan" || "${NODE_TYPE}" == "hysteria2" ]]; then
            read -rp "Certificate domain (e.g. ff.example.com): " CERT_DOMAIN
            echo -e "Cert mode | نحوه دریافت سرتیفیکت:"
            echo -e "  ${green}1.${plain} http  (port 80 must be open)"
            echo -e "  ${green}2.${plain} dns   (no port needed — needs DNS API token) | بدون نیاز به پورت"
            echo -e "  ${green}3.${plain} self  (self-signed, test only)"
            echo -e "  ${green}4.${plain} file  (already have cert files)"
            # anytls is TLS by definition, so "none" would produce a listener
            # with tls.Enabled false while every client still opens with a TLS
            # handshake: the node starts, logs nothing unusual, and simply
            # nobody can connect. The panel refuses the same combination
            # (V2nodeController rewrites tls=0 to 1 for anytls), so the wizard
            # must not offer it either. A REALITY node took the branch above.
            if [[ "${NODE_TYPE}" != "anytls" && "${NODE_TYPE}" != "hysteria2" && "${NODE_TYPE}" != "trojan" ]]; then
                echo -e "  ${green}5.${plain} none  (no TLS)"
                read -rp "Cert mode [1-5, default=1]: " cert_choice
            else
                read -rp "Cert mode [1-4, default=1]: " cert_choice
            fi
            CERT_EXTRA=""
            case "${cert_choice}" in
                2) CERT_MODE="dns" ;;
                3) CERT_MODE="self" ;;
                4) CERT_MODE="file" ;;
                5) if [[ "${NODE_TYPE}" == "anytls" || "${NODE_TYPE}" == "hysteria2" || "${NODE_TYPE}" == "trojan" ]]; then
                       echo -e "${yellow}This protocol requires TLS - using http instead${plain}"
                       CERT_MODE="http"
                   else
                       CERT_MODE="none"
                   fi ;;
                *) CERT_MODE="http" ;;
            esac
            # DNS-01 challenge: no port needed, survives closed/blocked port 80,
            # works behind CDN. Needs the DNS provider's API credentials.
            if [[ "${CERT_MODE}" == "dns" ]]; then
                read -rp "DNS provider [default: cloudflare]: " DNS_PROVIDER
                DNS_PROVIDER="${DNS_PROVIDER:-cloudflare}"
                read -rp "ACME email (e.g. you@example.com): " ACME_EMAIL
                if [[ "${DNS_PROVIDER}" == "cloudflare" ]]; then
                    read -rsp "Cloudflare API Token (Zone.DNS: Edit): " CF_TOKEN
                    echo ""
                    DNS_ENV_JSON="\"CLOUDFLARE_DNS_API_TOKEN\": \"$(json_escape "${CF_TOKEN}")\""
                else
                    echo -e "Enter DNS env vars as KEY=VALUE, comma separated (see go-acme/lego docs)"
                    read -rp "DNS env: " DNS_ENV_RAW
                    DNS_ENV_RAW="${DNS_ENV_RAW//, /,}"
                    DNS_ENV_JSON=""
                    IFS=',' read -ra _pairs <<< "${DNS_ENV_RAW}"
                    for _p in "${_pairs[@]}"; do
                        [[ -z "${_p}" ]] && continue
                        _k="${_p%%=*}"; _v="${_p#*=}"
                        [[ -n "${DNS_ENV_JSON}" ]] && DNS_ENV_JSON="${DNS_ENV_JSON}, "
                        DNS_ENV_JSON="${DNS_ENV_JSON}\"$(json_escape "${_k}")\": \"$(json_escape "${_v}")\""
                    done
                fi
                CERT_EXTRA=",
          \"Provider\": \"$(json_escape "${DNS_PROVIDER}")\",
          \"Email\": \"$(json_escape "${ACME_EMAIL}")\",
          \"DNSEnv\": { ${DNS_ENV_JSON} }"
            fi
            # Cert path includes domain name — avoids conflicts between nodes
            local CERT_DOMAIN_ESC
            CERT_DOMAIN_ESC="$(json_escape "${CERT_DOMAIN}")"
            NODE_CERT_BLOCK=",
        \"CertConfig\": {
          \"CertMode\": \"${CERT_MODE}\",
          \"RejectUnknownSni\": false,
          \"CertDomain\": \"${CERT_DOMAIN_ESC}\",
          \"CertFile\": \"/etc/V2bX/${CERT_DOMAIN_ESC}.cer\",
          \"KeyFile\": \"/etc/V2bX/${CERT_DOMAIN_ESC}.key\"${CERT_EXTRA}
        }"
        fi

        # Build this node's JSON
        local API_HOST_ESC API_KEY_ESC LISTEN_IP_ESC
        API_HOST_ESC="$(json_escape "${API_HOST}")"
        API_KEY_ESC="$(json_escape "${API_KEY}")"
        LISTEN_IP_ESC="$(json_escape "${LISTEN_IP}")"
        if [[ "${CORE_TYPE}" == "mdns" ]]; then
            # mdns node: no SingOptions/cert — the DNS-tunnel params (domain,
            # UDP port, encryption, node secret) arrive from the panel.
            ONE_NODE="{
      \"Core\": \"mdns\",
      \"ApiHost\": \"${API_HOST_ESC}\",
      \"ApiKey\": \"${API_KEY_ESC}\",
      \"NodeID\": ${NODE_ID},
      \"NodeType\": \"mdns\",
      \"Timeout\": 30,
      \"ListenIP\": \"${LISTEN_IP_ESC}\",
      \"SendIP\": \"\",
      \"DeviceOnlineMinTraffic\": 200,
      \"MinReportTraffic\": 0
    }"
        else
            ONE_NODE="{
      \"Core\": \"${CORE_TYPE}\",
      \"ApiHost\": \"${API_HOST_ESC}\",
      \"ApiKey\": \"${API_KEY_ESC}\",
      \"NodeID\": ${NODE_ID},
      \"NodeType\": \"${NODE_TYPE}\",
      \"Timeout\": 30,
      \"ListenIP\": \"${LISTEN_IP_ESC}\",
      \"SendIP\": \"\",
      \"DeviceOnlineMinTraffic\": 200,
      \"MinReportTraffic\": 0,
      \"SingOptions\": {
        \"EnableTFO\": false,
        \"EnableSniff\": true,
        \"SniffOverrideDestination\": true,
        \"EnableDNS\": false${MULTIPLEX_BLOCK}
      }${NODE_CERT_BLOCK}
    }"
        fi

        if [[ -n "${NODES_BLOCK}" ]]; then
            NODES_BLOCK="${NODES_BLOCK},
    ${ONE_NODE}"
        else
            NODES_BLOCK="    ${ONE_NODE}"
        fi

        echo ""
        read -rp "Add another node? | نود دیگری اضافه کنید؟ [y/N]: " add_more
        [[ "${add_more,,}" != "y" ]] && break
    done

    # ── Write & validate config before replacing ──────────────────
    mkdir -p /etc/V2bX || return 1
    local cfg_tmp LOG_LEVEL_ESC
    LOG_LEVEL_ESC="$(json_escape "${LOG_LEVEL}")"
    cfg_tmp=$(mktemp /etc/V2bX/.config.json.new.XXXXXX) || return 1
    chmod 600 "${cfg_tmp}"
    (umask 077; cat > "${cfg_tmp}" << CFGEOF
{
  "Log": {
    "Level": "${LOG_LEVEL_ESC}",
    "Output": ""
  },
  "Cores": [
${CORES_BLOCK}
  ],
  "Nodes": [
${NODES_BLOCK}
  ]
}
CFGEOF
    )
    if [[ -x /usr/local/V2bX/V2bX ]] && /usr/local/V2bX/V2bX check --help 2>/dev/null | grep -q -- '-c'; then
        if ! /usr/local/V2bX/V2bX check -c "${cfg_tmp}"; then
            rm -f -- "${cfg_tmp}"
            echo -e "${red}Generated config failed validation; existing /etc/V2bX/config.json was kept | فایل تنظیمات معتبر نبود و جایگزین نشد${plain}" >&2
            return 1
        fi
    fi

    # This file and its backup contain API/DNS credentials.
    if [[ -f /etc/V2bX/config.json ]]; then
        (umask 077; cp /etc/V2bX/config.json /etc/V2bX/config.json.bak)
        chmod 600 /etc/V2bX/config.json.bak
    fi
    mv -f -- "${cfg_tmp}" /etc/V2bX/config.json || { rm -f -- "${cfg_tmp}"; return 1; }
    chmod 600 /etc/V2bX/config.json

    echo ""
    echo -e "${green}Config saved | تنظیمات ذخیره شد: /etc/V2bX/config.json${plain}"
    echo -e "Nodes configured | تعداد نودها: ${yellow}${NODE_NUM}${plain}"
    echo -e "Restart to apply | اعمال تغییرات: ${yellow}v2bx restart${plain}"
}

# ================================================================
# X25519 key generation | تولید کلید X25519
# ================================================================
gen_x25519() {
    if [[ -x /usr/local/V2bX/V2bX ]]; then
        /usr/local/V2bX/V2bX x25519
        return $?
    fi
    if ! command -v openssl &>/dev/null; then
        echo -e "${red}openssl not found. Install with: apt install openssl${plain}"
        return 1
    fi
    echo -e "${green}Generating X25519 key pair | تولید جفت کلید X25519...${plain}"
    # Generate once, derive both keys from same pair; RawURL Base64 works on
    # GNU coreutils and Alpine BusyBox alike.
    local TMPKEY PRIVATE PUBLIC
    TMPKEY=$(openssl genpkey -algorithm X25519 2>/dev/null) || return 1
    PRIVATE=$(printf '%s\n' "$TMPKEY" | openssl pkey -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n=' | tr '+/' '-_')
    PUBLIC=$(printf '%s\n' "$TMPKEY"  | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n=' | tr '+/' '-_')
    echo -e "Private key | کلید خصوصی: ${yellow}${PRIVATE}${plain}"
    echo -e "Public key  | کلید عمومی: ${yellow}${PUBLIC}${plain}"
}

# ================================================================
# Install BBR | نصب BBR
# ================================================================
install_bbr() {
    if [[ x"${release}" == x"alpine" ]]; then
        echo -e "${red}BBR not supported on Alpine | BBR در Alpine پشتیبانی نمی‌شود${plain}"
        return
    fi
    # The same settings as `V2bX bbr`, written to one file that is replaced
    # whole: running this again changes nothing. It used to append to
    # /etc/sysctl.conf on every run.
    echo -e "${green}Enabling BBR + FQ and low-latency TCP settings | فعال‌سازی BBR + FQ و تنظیمات کم‌تأخیر...${plain}"
    modprobe tcp_bbr 2>/dev/null
    echo "tcp_bbr" > /etc/modules-load.d/v2bx-bbr.conf 2>/dev/null
    # Lines earlier versions appended; the file below sets the same values.
    if [[ -f /etc/sysctl.conf ]]; then
        sed -i -e '/^net\.core\.default_qdisc=fq$/d' \
               -e '/^net\.ipv4\.tcp_congestion_control=bbr$/d' /etc/sysctl.conf
    fi
    if [[ -f /etc/modules-load.d/modules.conf ]]; then
        sed -i '/^tcp_bbr$/d' /etc/modules-load.d/modules.conf
    fi
    rm -f /etc/sysctl.d/99-bbr.conf
    cat > /etc/sysctl.d/99-v2bx-network.conf << 'SYSCTLEOF'
# Written by the V2bX installer (same as `V2bX bbr`). Remove this file and reboot to undo.

# fair queueing: one busy download cannot hold back everyone's packets, and it paces BBR
net.core.default_qdisc=fq

# paces by measured bandwidth and RTT instead of backing off at every lost packet
net.ipv4.tcp_congestion_control=bbr

# at most 16 KiB queued unsent on connections this server opens; users' connections get it from V2bX itself
net.ipv4.tcp_notsent_lowat=16384

# a connection that paused keeps its speed instead of restarting slow
net.ipv4.tcp_slow_start_after_idle=0

# when large packets silently vanish on the path (common behind tunnels), find a size that passes
net.ipv4.tcp_mtu_probing=1
SYSCTLEOF
    sysctl -p /etc/sysctl.d/99-v2bx-network.conf &>/dev/null
    if sysctl net.ipv4.tcp_congestion_control | grep -q "bbr"; then
        echo -e "${green}BBR enabled successfully | BBR با موفقیت فعال شد${plain}"
        echo -e "  qdisc: $(sysctl -n net.core.default_qdisc 2>/dev/null)  notsent_lowat: $(sysctl -n net.ipv4.tcp_notsent_lowat 2>/dev/null)  slow_start_after_idle: $(sysctl -n net.ipv4.tcp_slow_start_after_idle 2>/dev/null)  mtu_probing: $(sysctl -n net.ipv4.tcp_mtu_probing 2>/dev/null)"
    else
        echo -e "${yellow}BBR may require a kernel upgrade. Current kernel: $(uname -r)${plain}"
    fi
}

# ================================================================
# Allow all ports | باز کردن تمام پورت‌ها
# ================================================================
allow_all_ports() {
    echo -e "${green}Opening all ports | باز کردن تمام پورت‌ها...${plain}"
    if command -v ufw &>/dev/null; then
        ufw disable 2>/dev/null
        echo -e "${green}UFW disabled | UFW غیرفعال شد${plain}"
    fi
    if command -v iptables &>/dev/null; then
        iptables -P INPUT ACCEPT
        iptables -P FORWARD ACCEPT
        iptables -P OUTPUT ACCEPT
        iptables -F
        echo -e "${green}iptables rules cleared | قوانین iptables پاک شدند${plain}"
    fi
    echo -e "${yellow}V2bX's shield still closes ports nothing needs. Open more with Shield.OpenPorts, or set Shield.Firewall to off | سپر V2bX همچنان پورت‌های بی‌استفاده را می‌بندد. برای باز کردن پورت دیگر Shield.OpenPorts را تنظیم کنید یا Shield.Firewall را off بگذارید${plain}"
}

# ================================================================
# Show status | نمایش وضعیت
# ================================================================
show_status() {
    if [[ x"${release}" == x"alpine" ]]; then
        if rc-service V2bX status &>/dev/null; then
            echo -e "V2bX status | وضعیت: ${green}Running | در حال اجرا${plain}"
        else
            echo -e "V2bX status | وضعیت: ${red}Stopped | متوقف${plain}"
        fi
    else
        if systemctl is-active --quiet V2bX; then
            echo -e "V2bX status | وضعیت: ${green}Running | در حال اجرا${plain}"
        else
            echo -e "V2bX status | وضعیت: ${red}Stopped | متوقف${plain}"
        fi
    fi
    installed_version=$(/usr/local/V2bX/V2bX version 2>/dev/null || echo "unknown")
    echo -e "Version | نسخه: ${green}${installed_version}${plain}"
}

# ================================================================
# Main menu | منوی اصلی
# ================================================================
setup_tunnel() {
    local HEDIOUM_INSTALL="https://raw.githubusercontent.com/PoriyaVali/Hedioum-Pool-Tunnel/main/install.sh"
    local LOG="/etc/V2bX/tunnel-setup.log"
    local INFO="/etc/V2bX/tunnel-info.txt"
    mkdir -p /etc/V2bX 2>/dev/null
    if [[ ! -e "$LOG" ]]; then
        (umask 077; : > "$LOG")
    fi
    chmod 600 "$LOG" 2>/dev/null

    # tlog: print to screen AND append a clean (color-stripped, token-redacted) timestamped line to $LOG
    tlog() {
        echo -e "$1"
        echo "[$(date '+%F %T')] $(echo -e "$1" | sed -E 's/\x1b\[[0-9;]*m//g; s/(-token[[:space:]]+)[^[:space:]]+/\1[REDACTED]/g')" >> "$LOG"
    }

    echo "===================== tunnel setup $(date '+%F %T') =====================" >> "$LOG"
    tlog "${green}=== Iran Relay Tunnel (Hedioum front) | تونل رله ایران ===${plain}"
    tlog "${yellow}Run on the FOREIGN V2bX node. Everything is logged to ${LOG}${plain}"
    tlog ""

    # 1) Auto-detect the V2bX inbound ports (exclude loopback-only listeners)
    if ! systemctl is-active --quiet V2bX 2>/dev/null; then
        tlog "${yellow}[!] V2bX is not running — start it first so ports can be auto-detected.${plain}"
    fi
    local PORTS
    PORTS=$(ss -tlnpH 2>/dev/null | awk '/V2bX/ && $4 !~ /^(127\.|\[?::1\]?:)/ {n=split($4,a,":"); print a[n]}' | sort -un | paste -sd, -)
    if [ -z "$PORTS" ]; then
        read -rp "Could not auto-detect inbound ports. Enter comma-separated ports: " PORTS
    fi
    PORTS="${PORTS// /}"
    [ -z "$PORTS" ] && { tlog "${red}[x] No inbound ports. Aborting.${plain}"; return 1; }
    local _p _ports_ok=1
    IFS=',' read -ra _port_list <<< "$PORTS"
    for _p in "${_port_list[@]}"; do
        if ! [[ "$_p" =~ ^[0-9]+$ ]] || (( 10#$_p < 1 || 10#$_p > 65535 )); then
            _ports_ok=0
            break
        fi
    done
    if [[ "$_ports_ok" -ne 1 ]]; then
        tlog "${red}[x] Invalid inbound ports (expected comma-separated 1-65535): ${PORTS}. Aborting.${plain}"
        return 1
    fi
    tlog "${green}[✓] Detected V2bX inbound ports: ${PORTS}${plain}"

    # 2) Tunnel (border-crossing) port the Iran relay connects to — keep SSH safe
    local TPORT
    read -rp "Tunnel listen port on THIS server (Iran relay connects here) [2222]: " TPORT
    TPORT=${TPORT:-2222}
    if ! [[ "$TPORT" =~ ^[0-9]+$ ]] || (( 10#$TPORT < 1 || 10#$TPORT > 65535 )); then
        tlog "${red}[x] Invalid tunnel port (must be 1-65535): ${TPORT}. Aborting.${plain}"
        return 1
    fi
    tlog "[i] Tunnel (border) port: ${TPORT}"

    # 3) Public IPv4 of this foreign node
    local PUBIP IPIN
    PUBIP=$(curl -fsS4 --connect-timeout 5 --max-time 8 https://api.ipify.org 2>/dev/null || curl -fsS4 --connect-timeout 5 --max-time 8 https://ifconfig.me 2>/dev/null || true)
    read -rp "Public IPv4 of THIS server [${PUBIP}]: " IPIN
    PUBIP=${IPIN:-$PUBIP}
    if ! [[ "$PUBIP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        tlog "${red}[x] Invalid public IPv4: ${PUBIP}. Aborting.${plain}"
        return 1
    fi
    local _oct _ip_ok=1
    IFS='.' read -ra _octs <<< "$PUBIP"
    for _oct in "${_octs[@]}"; do
        if (( 10#$_oct > 255 )); then
            _ip_ok=0
            break
        fi
    done
    if [[ "$_ip_ok" -ne 1 ]]; then
        tlog "${red}[x] Invalid public IPv4: ${PUBIP}. Aborting.${plain}"
        return 1
    fi
    tlog "[i] Foreign public IP: ${PUBIP}"

    # 4) Shared secret for both ends
    local TOKEN
    TOKEN=$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    tlog "[i] Shared token generated (stored in ${INFO})"

    # 4b) Multi-foreign relay: if this foreign will sit behind an Iran relay that
    # ALREADY fronts other foreign nodes, the relay command must MERGE (-add) into
    # that relay's config instead of overwriting it. Each foreign then needs a
    # UNIQUE public port on the relay (the relay binds each port once and rejects
    # a clash). A readable alias distinguishes this node in the relay config/logs.
    local ADDFLAG="" ALIAS MULTI
    ALIAS=$(hostname -s 2>/dev/null | tr -cd 'A-Za-z0-9._-')
    ALIAS=${ALIAS:-fr-${PUBIP//./-}}
    read -rp "Additional foreign behind a relay that already tunnels other nodes? [y/N]: " MULTI
    case "$MULTI" in
        [yY]*)
            ADDFLAG=" -add"
            tlog "${yellow}[i] Multi-foreign: the relay command will use -add (merge). Make sure THIS node's inbound ports (${PORTS}) do NOT clash with the other foreigns already on that relay, or the relay will reject them.${plain}"
            ;;
    esac

    # 5) Safely download + provision Hedioum (foreign role); redact any token in the log
    tlog "${green}[*] Installing & provisioning Hedioum (foreign) ...${plain}"
    local hed_rc=0
    (
        hed_tmp=$(mktemp /tmp/v2bx-hedioum.XXXXXX) || exit 1
        hed_out=$(mktemp /tmp/v2bx-hedioum-out.XXXXXX) || { rm -f -- "$hed_tmp"; exit 1; }
        chmod 600 "$hed_tmp" "$hed_out"
        trap 'rm -f -- "$hed_tmp" "$hed_out"' EXIT
        if ! curl -fLsS --connect-timeout 10 --max-time 60 -o "$hed_tmp" "$HEDIOUM_INSTALL" || [[ ! -s "$hed_tmp" ]]; then
            echo "Failed to download Hedioum installer" >&2
            exit 1
        fi
        bash "$hed_tmp" setup -role foreign -forward-host 127.0.0.1 -listen-port "$TPORT" -token "$TOKEN" 2>&1 | tee "$hed_out"
        sub_rc=${PIPESTATUS[0]}
        sed -E 's/\x1b\[[0-9;]*m//g; s/(-token[[:space:]]+)[^[:space:]]+/\1[REDACTED]/g' "$hed_out" >> "$LOG"
        exit "$sub_rc"
    ) || hed_rc=$?
    if [[ "$hed_rc" -ne 0 ]]; then
        tlog "${red}[x] Hedioum foreign setup failed (exit ${hed_rc}). Aborting. | راه‌اندازی تونل ناموفق بود.${plain}"
        return 1
    fi

    # 6) Build the Iran one-liner (double quotes keep <(...) literal, not executed)
    local IRAN_CMD="bash <(curl -s ${HEDIOUM_INSTALL}) setup -role iran -foreign-ip ${PUBIP} -foreign-port ${TPORT} -token ${TOKEN} -ports ${PORTS} -alias ${ALIAS}${ADDFLAG}"

    # 7) Persist all tunnel info with 0600 permissions so it can be retrieved later
    (umask 077; cat > "$INFO" <<INFOEOF
# V2bX <-> Hedioum tunnel   ($(date '+%F %T'))
foreign_public_ip = ${PUBIP}
tunnel_port       = ${TPORT}
inbound_ports     = ${PORTS}
auth_token        = ${TOKEN}
forward           = 127.0.0.1:<port>  (port-preserving, all TCP inbounds)

# Run this on the IRAN relay:
${IRAN_CMD}

# In the panel: set this node's host = <Iran relay IP>.
#   single foreign per relay  -> keep the same port.
#   multiple foreigns / relay -> each foreign needs a UNIQUE port: give this
#                                node a distinct panel port (port & server_port);
#                                V2bX binds it from the panel automatically.

# Live tunnel logs (both servers):  journalctl -u hedioum -f
# Setup log (this server):          ${LOG}
INFOEOF
    )
    chmod 600 "$INFO" 2>/dev/null

    tlog ""
    tlog "${green}==================================================${plain}"
    tlog "${green} FOREIGN side ready. Run THIS on your IRAN relay:${plain}"
    tlog "${green}==================================================${plain}"
    tlog "${yellow}${IRAN_CMD}${plain}"
    tlog "${green}==================================================${plain}"
    tlog "Saved to ${green}${INFO}${plain}  |  Setup log: ${green}${LOG}${plain}"
    tlog "Live tunnel logs: ${green}journalctl -u hedioum -f${plain}"
    tlog "Then in the panel set this node's ${green}host = Iran relay IP${plain}."
    tlog "  ${yellow}single foreign/relay: keep the port. multiple foreigns/relay: give each a UNIQUE port.${plain}"
}

stop_tunnel() {
    echo -e "${green}=== Stop tunnel (go direct) | توقف تونل (اتصال مستقیم) ===${plain}"
    if systemctl list-unit-files 2>/dev/null | grep -q '^hedioum\.service'; then
        systemctl stop hedioum 2>/dev/null
        systemctl disable hedioum 2>/dev/null   # persists across reboot
        echo -e "${green}[✓] Hedioum tunnel stopped & disabled on THIS node (won't start on reboot).${plain}"
        echo -e "${green}[✓] هستهٔ تونل روی این نود متوقف و غیرفعال شد (بعد از ری‌استارت هم خاموش می‌ماند).${plain}"
    else
        echo -e "${yellow}[!] No hedioum service on this node.${plain}"
    fi
    echo ""
    echo -e "${yellow}To fully go direct, ALSO do these two (order matters):${plain}"
    echo -e "  ${green}1)${plain} In the panel, revert this node's ${green}host${plain} back to its own domain/IP."
    echo -e "  ${green}2)${plain} On the IRAN relay:  ${green}systemctl disable --now hedioum${plain}"
    [ -f /etc/V2bX/tunnel-info.txt ] && echo -e "  (tunnel details: /etc/V2bX/tunnel-info.txt)"
    echo ""
    echo -e "Re-enable the tunnel later:  ${green}systemctl enable --now hedioum${plain}  (or menu 15 to reconfigure)."
}

show_menu() {
    # Show running status in header
    if [[ x"${release}" == x"alpine" ]]; then
        if rc-service V2bX status &>/dev/null; then
            STATUS="${green}Running | در حال اجرا${plain}"
        else
            STATUS="${red}Stopped | متوقف${plain}"
        fi
    elif systemctl is-active --quiet V2bX 2>/dev/null; then
        STATUS="${green}Running | در حال اجرا${plain}"
    else
        STATUS="${red}Stopped | متوقف${plain}"
    fi

    echo -e "
  ${green}V2bX Management | مدیریت V2bX${plain}
  ${green}GitHub: https://github.com/${GITHUB_REPO}${plain}
  Status | وضعیت: ${STATUS}
  ————————————————
  ${green}0.${plain}  Exit | خروج
  ${green}1.${plain}  Install V2bX | نصب V2bX
  ${green}2.${plain}  Update V2bX | به‌روزرسانی V2bX
  ${green}3.${plain}  Uninstall V2bX | حذف V2bX
  ————————————————
  ${green}4.${plain}  Start | راه‌اندازی
  ${green}5.${plain}  Stop | توقف
  ${green}6.${plain}  Restart | راه‌اندازی مجدد
  ${green}7.${plain}  Status | وضعیت
  ${green}8.${plain}  View logs | مشاهده لاگ
  ————————————————
  ${green}9.${plain}  Generate config wizard | راهنمای ساخت تنظیمات
  ${green}10.${plain} Edit config | ویرایش تنظیمات
  ${green}11.${plain} Generate X25519 key | تولید کلید X25519
  ${green}12.${plain} BBR + low-latency TCP | BBR و تنظیمات کم‌تأخیر
  ${green}13.${plain} Allow all ports | باز کردن تمام پورت‌ها
  ${green}14.${plain} Certificate expiry | انقضای گواهی‌ها
  ${green}15.${plain} Setup Iran tunnel | راه‌اندازی تونل ایران
  ${green}16.${plain} Stop tunnel (go direct) | توقف تونل
  ${green}17.${plain} Attack shield status | وضعیت سپر حمله
  ————————————————
 "
    read -rp "Choose | انتخاب [0-17]: " num
    case "${num}" in
        0) exit 0 ;;
        1)
            install_base
            get_version "$1" || return 1
            install_V2bX
            ;;
        2) update_V2bX "$1" ;;
        3) uninstall_V2bX ;;
        4)
            if v2bx_service start; then
                echo -e "${green}Started | راه‌اندازی شد${plain}"
            else
                echo -e "${red}Start failed | راه‌اندازی ناموفق بود${plain}"
                return 1
            fi
            ;;
        5)
            if v2bx_service stop; then
                echo -e "${green}Stopped | متوقف شد${plain}"
            else
                echo -e "${red}Stop failed | توقف ناموفق بود${plain}"
                return 1
            fi
            ;;
        6)
            if v2bx_service restart; then
                echo -e "${green}Restarted | مجدداً راه‌اندازی شد${plain}"
            else
                echo -e "${red}Restart failed | راه‌اندازی مجدد ناموفق بود${plain}"
                return 1
            fi
            ;;
        7) show_status ;;
        8) journalctl -u V2bX.service -e --no-pager -f ;;
        9) generate_config ;;
        10) nano /etc/V2bX/config.json ;;
        11) gen_x25519 ;;
        12) install_bbr ;;
        13) allow_all_ports ;;
        14) V2bX cert ;;
        15) setup_tunnel ;;
        16) stop_tunnel ;;
        17) /usr/local/V2bX/V2bX shield status ;;
        *) echo -e "${red}Invalid option | گزینه نامعتبر${plain}" ;;
    esac
}

# ================================================================
# Smart setup | نصب/آپدیت هوشمند
# ================================================================
# If V2bX is already installed -> update, otherwise -> fresh install
# اگر V2bX نصب باشد آپدیت می‌شود، در غیر این صورت نصب می‌شود
smart_setup() {
    if [[ -f /usr/local/V2bX/V2bX ]]; then
        echo -e "${green}V2bX is already installed, updating... | V2bX نصب است، در حال به‌روزرسانی...${plain}"
        update_V2bX "$1"
    else
        echo -e "${green}V2bX is not installed, installing... | V2bX نصب نیست، در حال نصب...${plain}"
        install_base
        get_version "$1" || return 1
        install_V2bX || return 1
        if [[ x"${release}" == x"alpine" ]]; then
            v2bx_service start || return 1
        else
            systemctl enable V2bX >/dev/null 2>&1
            v2bx_service start || return 1
        fi
        show_status
    fi
}

# ================================================================
# Entry point | نقطه ورود
# ================================================================
# If called with argument, use it as target version
# اگر با آرگومان فراخوانی شود، آن را به عنوان نسخه هدف استفاده می‌کند

if [[ $# -ge 1 ]]; then
    case "$1" in
        install)
            install_base
            get_version "${2:-}" || exit 1
            install_V2bX
            ;;
        update)
            update_V2bX "$2"
            ;;
        setup|auto)
            smart_setup "$2"
            ;;
        uninstall)
            uninstall_V2bX
            ;;
        *)
            show_menu "$1"
            ;;
    esac
else
    show_menu
fi
