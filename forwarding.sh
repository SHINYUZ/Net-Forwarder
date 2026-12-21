
#!/bin/bash

# ====================================================
#  转发脚本 Script v1.7.7 By Shinyuz
#  快捷键: zf
#  更新内容: 单文件系统分流 + 安装兼容检查 + 保留累计流量
# ====================================================

# BEGIN PLATFORM DETECTION
nf_is_openwrt() {
    local release_file=${1:-/etc/openwrt_release} os_file=${2:-/etc/os-release}
    [[ ! -r "$release_file" ]] || return 0
    [[ -r "$os_file" ]] || return 1
    local ID=""
    # shellcheck disable=SC1090
    . "$os_file"
    case "${ID,,}" in
        openwrt|immortalwrt|istoreos) return 0 ;;
        *) return 1 ;;
    esac
}
# END PLATFORM DETECTION

# 两套实现保存在同一文件中；OpenWrt 仅在独立子 shell 中执行。
nf_openwrt_main() (
# BEGIN OPENWRT IMPLEMENTATION
set -o pipefail
umask 077
APP=realms
TABLE=realms_forwarder
PREFIX=realms_p
OWNER=net-forwarder-openwrt-v1
HOME_DIR=/usr/libexec/realms
CONF_DIR=/etc/realms
RUN_DIR=/var/run/realms
STATE="$CONF_DIR/rules.json"
CONFIG="$CONF_DIR/realm.json"
BINARY="$HOME_DIR/realms"
PANEL="$HOME_DIR/forwarding.sh"
BUNDLE_SOURCE=$(readlink -f "${BASH_SOURCE[0]}")
SERVICE=/etc/init.d/realms
SHORTCUT=/usr/bin/zf
STATS="$RUN_DIR/traffic.json"
SAVED_STATS="$CONF_DIR/traffic.json"
VERSION=1.7.7
TIMEOUT_BIN=""

error() { printf '错误：%s\n' "$*" >&2; }
wait_lock() {
    local max_wait=$1 descriptor=$2 attempt message status
    # BusyBox flock 没有 -w；只用其支持的 -n 重试，不替换系统 flock。
    [[ "$max_wait" =~ ^[0-9]{1,5}$ && "$descriptor" =~ ^[0-9]{1,4}$ ]] || return 2
    max_wait=$((10#$max_wait))
    for ((attempt=0; attempt<=max_wait; attempt++)); do
        if message=$(flock -n "$descriptor" 2>&1); then return 0; else status=$?; fi
        # 忙锁返回 1 且无错误输出；参数/文件描述符等错误立即报告，不误称锁被占用。
        if [[ "$status" != 1 || -n "$message" ]]; then
            [[ -z "$message" ]] || printf '%s\n' "$message" >&2
            return 2
        fi
        if ((attempt==max_wait)); then error '等待锁超时，请稍后重试。'; return 1; fi
        sleep 1 || return 2
    done
}
atomic_copy() {
    local source=$1 destination=$2 temporary
    temporary=$(mktemp "${destination}.new.XXXXXX") || return 1
    if ! cp -p "$source" "$temporary" || ! mv -f "$temporary" "$destination"; then
        rm -f "$temporary"
        return 1
    fi
}
require_openwrt() {
    [[ "$EUID" == 0 ]] || { error '请使用 root。'; return 1; }
    nf_is_openwrt && [[ -r /etc/rc.common ]] || { error '此分支需要 OpenWrt/procd。'; return 1; }
    case "$(uname -m)" in
        x86_64) TARGET=x86_64-unknown-linux-musl ;;
        aarch64|arm64) TARGET=aarch64-unknown-linux-musl ;;
        *) error '当前仅支持 x86_64 和 aarch64。'; return 1 ;;
    esac
}
timeout_compatible() {
    local candidate=$1 status
    "$candidate" -k 1 2 "$BASH" -c 'exit 0' >/dev/null 2>&1 || return 1
    if "$candidate" -k 1 2 "$BASH" -c 'exit 23' >/dev/null 2>&1; then return 1; else status=$?; fi
    [[ "$status" == 23 ]] || return 1
    # BusyBox 的 timeout 不保证返回 GNU 的 124，不能用于下面的配置启动探测。
    if "$candidate" -k 1 1 "$BASH" -c 'exec sleep 5' >/dev/null 2>&1; then return 1; else status=$?; fi
    [[ "$status" == 124 ]]
}
select_timeout() {
    [[ -z "$TIMEOUT_BIN" || ! -x "$TIMEOUT_BIN" ]] || return 0
    local candidate path_timeout
    path_timeout=$(type -P timeout) || path_timeout=""
    # OpenWrt alternatives 的真实路径优先，避免 PATH 前面的 BusyBox 别名遮蔽它。
    for candidate in /usr/libexec/timeout-coreutils "$path_timeout"; do
        [[ -n "$candidate" && -x "$candidate" ]] || continue
        if timeout_compatible "$candidate"; then TIMEOUT_BIN=$candidate; return 0; fi
    done
    return 1
}
install_dependencies() {
    local tool package
    local -a packages=()
    for tool in curl jq flock ss; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            package=$tool
            packages+=("$package")
        fi
    done
    select_timeout || packages+=(coreutils-timeout)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-bundle)
    if (( ${#packages[@]} )); then
        if command -v opkg >/dev/null 2>&1; then
            opkg update && opkg install "${packages[@]}" || return 1
        elif command -v apk >/dev/null 2>&1; then
            apk update && apk add "${packages[@]}" || return 1
        else
            error '缺少依赖且未发现 opkg/apk。'
            return 1
        fi
    fi
    for tool in fw4 uci ubus nft jq curl flock ss awk cat chmod cmp cp cut date grep head ln logread mkdir mktemp mv readlink rm sed sleep sort tail tar uname; do
        command -v "$tool" >/dev/null 2>&1 || { error "缺少 $tool。"; return 1; }
    done
    select_timeout || { error 'coreutils-timeout 的参数或超时退出码不兼容。'; return 1; }
    ss -H -lntup >/dev/null 2>&1 || { error '无法检查本机监听端口。'; return 1; }
    # OpenWrt 默认 jq 不含 Oniguruma；仅检查实际使用的 JSON/字符处理能力。
    jq -e -n '{rules:[1,2]} | (.rules|all(.[];.>0)) and ("a"|explode==[97])' >/dev/null 2>&1 \
        || { error 'jq 无法执行所需的 JSON 操作。'; return 1; }
    curl --version | grep -Ei '^Protocols:.*[[:space:]]https([[:space:]]|$)' >/dev/null || { error 'curl 不支持 HTTPS。'; return 1; }
    uci -q -X show firewall >/dev/null || { error '无法读取防火墙配置。'; return 1; }
    nft -j list tables >/dev/null 2>&1 || { error '需要可用的 nftables JSON 接口及 NET_ADMIN 权限。'; return 1; }
    ubus call service list >/dev/null 2>&1 || { error 'procd/ubus 不可用。'; return 1; }
}
owned_installation() {
    [[ -f "$CONF_DIR/owner" && ! -L "$CONF_DIR" && ! -L "$HOME_DIR" && ! -L "$RUN_DIR" ]] \
        && [[ "$(cat "$CONF_DIR/owner")" == "$OWNER" ]]
}
installation_ready() {
    owned_installation && [[ -x "$BINARY" && -x "$PANEL" && -x "$SERVICE" ]] \
        && grep -Fxq "# $OWNER" "$SERVICE" \
        && validate_state "$STATE" \
        && jq -e '.endpoints|type=="array"' "$CONFIG" >/dev/null 2>&1
}
claim_namespace() {
    local desired_zone=${1:-wan} path sections
    [[ "$desired_zone" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$ ]] || { error '区域名不合法。'; return 1; }
    if owned_installation; then
        if [[ -n "${1:-}" && "$(jq -r '.wan_zone' "$STATE")" != "$desired_zone" ]]; then
            error '已有安装，请用 zf wan 区域名 更改区域。'
            return 1
        fi
        return 0
    fi
    for path in "$CONF_DIR" "$HOME_DIR" "$RUN_DIR" "$SERVICE"; do
        if [[ -e "$path" || -L "$path" ]]; then
            error "程序路径已被其他安装占用，拒绝接管: $path"
            return 1
        fi
    done
    if nft list table inet "$TABLE" >/dev/null 2>&1; then
        error "nft 表 $TABLE 已存在且无法确认归属。"
        return 1
    fi
    if ubus call service list "{\"name\":\"$APP\"}" 2>/dev/null | jq -e --arg app "$APP" '.[$app] != null' >/dev/null; then
        error "procd 服务名 $APP 已被占用，拒绝接管。"
        return 1
    fi
    sections=$(uci -q -X show firewall) || { error '无法读取防火墙配置。'; return 1; }
    if grep -E "^firewall\.${PREFIX}[0-9]+=" <<< "$sections" >/dev/null; then
        error '发现没有归属标记的 realms 防火墙 section，拒绝接管。'
        return 1
    fi
    zone_exists "$desired_zone" || return 1
    mkdir -p "$CONF_DIR" "$HOME_DIR" "$RUN_DIR" || return 1
    printf '%s\n' "$OWNER" > "$CONF_DIR/owner" || return 1
    jq -n --arg zone "$desired_zone" '{version:1,wan_zone:$zone,rules:[]}' > "$STATE"
}
require_owned() { owned_installation || { error '尚未安装，或配置目录归属不匹配。'; return 1; }; }
validate_state() {
    jq -e '
        def ascii_alnum:
            (.>=48 and .<=57) or (.>=65 and .<=90) or (.>=97 and .<=122);
        .version==1 and
        (.wan_zone|type=="string" and (explode|length>0 and
            (.[0]|ascii_alnum or .==95) and all(.[];ascii_alnum or .==95 or .==45))) and
        (.rules|type=="array") and
        ([.rules[].port]|length == (unique|length)) and
        all(.rules[];
            (.port|type=="number" and floor==. and .>=1 and .<=65535) and
            (.remote_port|type=="number" and floor==. and .>=1 and .<=65535) and
            (.host|type=="string" and (explode|length>0 and
                all(.[];ascii_alnum or .==95 or .==46 or .==58 or .==37 or .==45))) and
            (.proto=="both" or .proto=="tcp" or .proto=="udp") and
            (.remark|type=="string" and (explode|all(.[];.>=32 and .!=127))) and
            (.enabled|type=="boolean") and
            (.quota_gib|type=="number" and floor==. and .>=0 and .<=1000000) and
            (.reset_day|type=="number" and floor==. and .>=0 and .<=31) and
            (.rate_mbps|type=="number" and floor==. and .>=0 and .<=100000))
    ' "$1" >/dev/null || { error '规则数据不合法。'; return 1; }
}
ipv6_available() {
    local path=${1:-/proc/net/if_inet6} address rest
    # procfs 的 st_size 通常为 0，必须实际读取，不能用 -s 判断 IPv6。
    [[ -r "$path" ]] && read -r address rest < "$path" && [[ "$address" =~ ^[[:xdigit:]]{32}$ ]]
}
render_config() {
    local state_file=$1 output=$2 listen_ip='[::]'
    ipv6_available || listen_ip=0.0.0.0
    jq --arg bind "$listen_ip" '{
        log:{level:"warn",output:"stderr"},
        network:{use_udp:true,tcp_timeout:300,udp_timeout:30},
        endpoints:[.rules[] | {
            listen:($bind+":"+(.port|tostring)),
            remote:((if (.host|contains(":")) then "["+.host+"]" else .host end)+":"+(.remote_port|tostring)),
            network:{no_tcp:(.proto=="udp"),use_udp:(.proto!="tcp")}
        }]
    }' "$state_file" > "$output"
}
run_version() { select_timeout && "$TIMEOUT_BIN" -k 2 10 "$1" --version; }
probe_config() {
    local binary=$1 config=$2 directory=$3 status
    jq 'if (.endpoints|length)==0 then .endpoints=[{listen:"127.0.0.1:0",remote:"127.0.0.1:9",network:{use_udp:true}}]
        else .endpoints |= map(.listen="127.0.0.1:0") end' "$config" > "$directory/probe.json" || return 1
    select_timeout || { error 'coreutils-timeout 的参数或超时退出码不兼容。'; return 1; }
    if (unset REALM_CONF; "$TIMEOUT_BIN" -k 2 3 "$binary" -c "$directory/probe.json") > "$directory/probe.log" 2>&1; then
        status=0
    else status=$?; fi
    [[ "$status" == 124 ]]
}
latest_version() {
    local tag
    tag=$(curl -fsSL --connect-timeout 8 --max-time 15 https://api.github.com/repos/zhboner/realm/releases/latest | jq -r '.tag_name // empty')
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]] || tag=v2.9.1
    printf '%s\n' "$tag"
}
version_older() {
    local left=${1#v} right=${2#v} i l r
    local -a lv rv
    left=${left%%-*}; right=${right%%-*}
    IFS=. read -r -a lv <<< "$left"
    IFS=. read -r -a rv <<< "$right"
    for i in 0 1 2; do
        l=${lv[$i]:-0}; r=${rv[$i]:-0}
        [[ "$l" =~ ^[0-9]{1,9}$ && "$r" =~ ^[0-9]{1,9}$ ]] || return 1
        ((10#$l>=10#$r)) || return 0
        ((10#$l<=10#$r)) || return 1
    done
    return 1
}
download_candidate() {
    local version=$1 directory=$2 raw url member
    raw="https://github.com/zhboner/realm/releases/download/$version/realm-$TARGET.tar.gz"
    for url in "$raw" "https://gh-proxy.com/$raw" "https://ghproxy.net/$raw"; do
        rm -f "$directory/download.tar.gz" "$directory/candidate"
        curl -fsSL --connect-timeout 10 --max-time 90 "$url" -o "$directory/download.tar.gz" || continue
        member=$(tar -tzf "$directory/download.tar.gz" 2>/dev/null | awk '!found && ($0=="realm" || $0=="./realm") {print; found=1}') || continue
        [[ -n "$member" ]] || continue
        if tar -xOzf "$directory/download.tar.gz" "$member" > "$directory/candidate" \
            && [[ -s "$directory/candidate" ]] && chmod 755 "$directory/candidate"; then return 0; fi
    done
    return 1
}
service_running() {
    ubus call service list "{\"name\":\"$APP\"}" 2>/dev/null | \
        jq -e --arg app "$APP" '.[$app].instances.main.running == true' >/dev/null
}
service_failed() {
    ubus call service list "{\"name\":\"$APP\"}" 2>/dev/null | \
        jq -e --arg app "$APP" '.[$app].instances.main != null and .[$app].instances.main.running != true' >/dev/null
}
service_enabled() { "$SERVICE" enabled >/dev/null 2>&1; }
child_running() {
    local pid executable
    [[ -r "$RUN_DIR/realm.pid" ]] || return 1
    read -r pid < "$RUN_DIR/realm.pid"
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null || return 1
    executable=$(readlink "/proc/$pid/exe") || return 1
    [[ "$executable" == "$BINARY" ]]
}
wait_service() {
    local pid="" next_pid count
    count=$(jq '.rules|length' "$STATE") || return 1
    # 等待 procd 和 nft 初始化，避免尚未启动子进程时误判。
    local attempt
    for ((attempt=0; attempt<20; attempt++)); do
        if service_running; then
            if (( count == 0 )); then return 0; fi
            if child_running; then
                read -r next_pid < "$RUN_DIR/realm.pid"
                if [[ "$next_pid" == "$pid" ]] && owned_listeners_ready "$next_pid"; then return 0; fi
                pid=$next_pid
            fi
        fi
        sleep 1
    done
    return 1
}
owned_listeners_ready() {
    local pid=$1 sockets port proto protocol
    sockets=$(ss -H -lntup) || return 1
    while read -r port proto; do
        for protocol in tcp udp; do
            [[ "$proto" == both || "$proto" == "$protocol" ]] || continue
            if ! awk -v p="$port" -v proto="$protocol" -v pid="$pid" '
                $1==proto { address=$5; sub(/.*:/,"",address); if(address==p && index($0,"pid="pid",")>0) found=1 }
                END {exit !found}' <<< "$sockets"; then return 1; fi
        done
    done < <(jq -r '.rules[]|"\(.port) \(.proto)"' "$STATE")
}
restart_service() {
    local status=0 action services
    services=$(ubus call service list "{\"name\":\"$APP\"}") || return 1
    action=$(jq -r --arg app "$APP" '
        if type!="object" then error("invalid procd service list")
        elif .[$app]==null then "start"
        elif (.[$app]|type)=="object" then "restart"
        else error("invalid procd service entry") end' <<< "$services") || return 1
    [[ "$action" == start || "$action" == restart ]] || return 1
    # 没有已注册服务时直接 start，避免首次安装 restart 先 stop 报 Not found。
    # 操作锁(8)始终持有；释放采样锁(9)，允许新守护进程完成启动。
    flock -u 9 || return 1
    "$SERVICE" "$action" && wait_service || status=1
    wait_lock 20 9 || return 1
    return "$status"
}
write_service() {
    cat > "$SERVICE" <<EOF || return 1
#!/bin/sh /etc/rc.common
# $OWNER
START=95
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance main
    procd_set_param command /bin/bash "$PANEL" daemon
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param term_timeout 15
    procd_close_instance
}
EOF
    chmod 755 "$SERVICE"
}
operation() (
    require_owned || return 1
    mkdir -p "$RUN_DIR" || return 1
    exec 8>"$RUN_DIR/operation.lock" || return 1
    wait_lock 20 8 || return $?
    exec 9>"$RUN_DIR/state.lock" || return 1
    wait_lock 20 9 || return 1
    "$@"
)

zone_exists() {
    local wanted=$1 section sections
    sections=$(uci -q -X show firewall | sed -n 's/^firewall\.\([^.=]*\)=zone$/\1/p') || return 1
    while read -r section; do
        [[ "$(uci -q get "firewall.$section.name")" != "$wanted" ]] || return 0
    done <<< "$sections"
    error "未找到防火墙区域: $wanted"
    return 1
}
port_in_spec() {
    local wanted=$1 specification=${2//,/ } piece first last
    [[ -n "$specification" ]] || return 0
    for piece in $specification; do
        if [[ "$piece" =~ ^([0-9]+)[-:]([0-9]+)$ ]]; then
            first=$((10#${BASH_REMATCH[1]})); last=$((10#${BASH_REMATCH[2]}))
            (( wanted < first || wanted > last )) || return 0
        elif [[ "$piece" =~ ^[0-9]+$ ]]; then
            (( wanted != 10#$piece )) || return 0
        else
            # 无法识别的端口表达式不能安全判定不冲突。
            return 0
        fi
    done
    return 1
}
protocols_overlap() {
    local requested=$1 existing=$2
    [[ -n "$existing" ]] || return 0
    [[ "$existing" != *all* && "$existing" != *any* && "$existing" != *tcpudp* ]] || return 0
    [[ "$requested" == udp || "$existing" != *tcp* ]] || return 0
    [[ "$requested" == tcp || "$existing" != *udp* ]] || return 0
    return 1
}
assert_no_redirect() {
    local port=$1 proto=$2 zone=$3 section source enabled protocols ports sections
    sections=$(uci -q -X show firewall | sed -n 's/^firewall\.\([^.=]*\)=redirect$/\1/p') || return 1
    while read -r section; do
        [[ -n "$section" ]] || continue
        source=$(uci -q get "firewall.$section.src")
        [[ "$source" == "$zone" || "$source" == '*' ]] || continue
        enabled=$(uci -q get "firewall.$section.enabled")
        [[ "$enabled" != 0 ]] || continue
        protocols=$(uci -q get "firewall.$section.proto")
        protocols_overlap "$proto" "$protocols" || continue
        ports=$(uci -q get "firewall.$section.src_dport")
        if port_in_spec "$port" "$ports"; then
            error "端口 $port 与已有 WAN 端口转发冲突: $(uci -q get "firewall.$section.name") ($section)，请换一个本地端口。"
            return 1
        fi
    done <<< "$sections"
    return 0
}
assert_port_available() {
    local port=$1 proto=$2 sockets line netid address own_pid="" found_pid candidate_pid
    sockets=$(ss -H -lntup) || { error '无法检查本机监听端口。'; return 1; }
    if child_running; then read -r own_pid < "$RUN_DIR/realm.pid"; fi
    while IFS= read -r line; do
        read -r netid _ _ _ address _ <<< "$line"
        [[ "$netid" == tcp || "$netid" == udp ]] || continue
        [[ "$proto" == both || "$proto" == "$netid" ]] || continue
        [[ "${address##*:}" == "$port" ]] || continue
        found_pid=0
        while read -r candidate_pid; do
            found_pid=1
            [[ -n "$own_pid" && "$candidate_pid" == "$own_pid" ]] || {
                error "端口 $port/$netid 已由其他服务占用。"; return 1;
            }
        done < <(printf '%s\n' "$line" | grep -o 'pid=[0-9]*' | cut -d= -f2)
        (( found_pid )) || { error "端口 $port/$netid 已被占用且无法确认进程归属。"; return 1; }
    done <<< "$sockets"
}
validate_ports() {
    local state_file=$1 zone port proto
    zone=$(jq -r '.wan_zone' "$state_file") || return 1
    zone_exists "$zone" || return 1
    while read -r port proto; do
        assert_no_redirect "$port" "$proto" "$zone" && assert_port_available "$port" "$proto" || return 1
    done < <(jq -r '.rules[] | "\(.port) \(.proto)"' "$state_file")
}
rollback_firewall() {
    local directory=$1
    [[ -f "$directory/firewall.applied" ]] || return 0
    if ! cmp -s /etc/config/firewall "$directory/firewall.applied"; then
        error "防火墙配置被其他程序并发修改，未覆盖；原配置备份: $directory/firewall.before"
        return 1
    fi
    atomic_copy "$directory/firewall.before" /etc/config/firewall && fw4 reload
}
assert_firewall_committed() {
    local changes
    changes=$(uci -q changes firewall) || { error '无法读取防火墙配置。'; return 1; }
    [[ -z "$changes" ]] || { error '防火墙存在尚未提交的更改，请先在 LuCI 保存/应用或撤销。'; return 1; }
}
sync_firewall() {
    local state_file=$1 directory=$2 section port proto zone existing expected sections
    local -a uc
    assert_firewall_committed || return 1
    mkdir -p "$directory/uci-config" "$directory/uci-delta" || return 1
    cp -p /etc/config/firewall "$directory/firewall.before" || return 1
    cp -p /etc/config/firewall "$directory/uci-config/firewall" || return 1
    uc=(uci -c "$directory/uci-config" -t "$directory/uci-delta")
    sections=$("${uc[@]}" -q -X show firewall | sed -n 's/^firewall\.\([^.=]*\)=.*$/\1/p' | sort -u) || return 1
    while read -r section; do
        if [[ "$section" =~ ^${PREFIX}([0-9]+)$ ]]; then
            port=${BASH_REMATCH[1]}
            expected="$APP managed $port"
            existing=$("${uc[@]}" -q get "firewall.$section.name")
            [[ "$existing" == "$expected" ]] || { error "保留名称 $section 被其他规则占用，停止操作。"; return 1; }
            if ! jq -e --argjson port "$port" 'any(.rules[];.port==$port)' "$state_file" >/dev/null; then
                "${uc[@]}" -q delete "firewall.$section" || return 1
            fi
        fi
    done <<< "$sections"
    zone=$(jq -r '.wan_zone' "$state_file") || return 1
    while read -r port proto; do
        section="${PREFIX}${port}"
        [[ "$proto" != both ]] || proto='tcp udp'
        "${uc[@]}" set "firewall.$section=rule" \
            && "${uc[@]}" set "firewall.$section.name=$APP managed $port" \
            && "${uc[@]}" set "firewall.$section.src=$zone" \
            && "${uc[@]}" set "firewall.$section.dest_port=$port" \
            && "${uc[@]}" set "firewall.$section.proto=$proto" \
            && "${uc[@]}" set "firewall.$section.target=ACCEPT" \
            && "${uc[@]}" set "firewall.$section.family=any" \
            && "${uc[@]}" set "firewall.$section.enabled=1" || return 1
        if "${uc[@]}" -q get "firewall.$section.dest" >/dev/null; then
            "${uc[@]}" delete "firewall.$section.dest" || return 1
        fi
        # 故意不设置 dest：这是到路由器本机的 input 放行，不是 DNAT redirect。
    done < <(jq -r '.rules[] | "\(.port) \(.proto)"' "$state_file")
    "${uc[@]}" commit firewall || return 1
    cmp -s /etc/config/firewall "$directory/firewall.before" || { error '防火墙配置发生并发修改，请重试。'; return 1; }
    if cmp -s /etc/config/firewall "$directory/uci-config/firewall"; then return 0; fi
    atomic_copy "$directory/uci-config/firewall" /etc/config/firewall || return 1
    cp /etc/config/firewall "$directory/firewall.applied" || return 1
    if ! fw4 check || ! fw4 reload; then
        rollback_firewall "$directory" || true
        # 已尝试恢复，外层不再将当前配置当作成功应用后的配置。
        rm -f "$directory/firewall.applied"
        return 1
    fi
}

nft_table_owned() {
    local comment
    comment=$(nft -j list table inet "$TABLE" 2>/dev/null | jq -r --arg table "$TABLE" '.nftables[]|.table? // empty|select(.name==$table)|.comment // empty') || return 1
    [[ "$comment" == "$OWNER:"* ]]
}
ensure_nft_table() {
    local temporary epoch
    if nft list table inet "$TABLE" >/dev/null 2>&1; then
        nft_table_owned || { error "nft 表 $TABLE 的归属不匹配。"; return 1; }
        return 0
    fi
    epoch=$(cat /proc/sys/kernel/random/uuid 2>/dev/null) || epoch="$$-$(date +%s)"
    temporary=$(mktemp "$RUN_DIR/base.XXXXXX") || return 1
    cat > "$temporary" <<EOF || { rm -f "$temporary"; return 1; }
add table inet $TABLE { comment "$OWNER:$epoch"; }
add set inet $TABLE blocked_tcp { type inet_service; }
add set inet $TABLE blocked_udp { type inet_service; }
add chain inet $TABLE input_guard { type filter hook input priority -20; policy accept; }
add chain inet $TABLE output_guard { type filter hook output priority -20; policy accept; }
add chain inet $TABLE input_stats { type filter hook input priority 10; policy accept; }
add chain inet $TABLE output_stats { type filter hook output priority 10; policy accept; }
add rule inet $TABLE input_guard tcp dport @blocked_tcp drop
add rule inet $TABLE input_guard udp dport @blocked_udp drop
EOF
    if ! nft --check --file "$temporary" || ! nft --file "$temporary"; then rm -f "$temporary"; return 1; fi
    rm -f "$temporary"
}
apply_nft_rules() {
    local state_file=$1 directory=$2 port proto rate bytes counter chain protocol
    ensure_nft_table || return 1
    local batch="$directory/policy.nft" snapshot="$directory/nft.json"
    nft -j list table inet "$TABLE" > "$snapshot" || return 1
    printf 'flush chain inet %s input_stats\nflush chain inet %s output_stats\nflush chain inet %s output_guard\n' "$TABLE" "$TABLE" "$TABLE" > "$batch"
    printf 'add rule inet %s output_guard tcp sport @blocked_tcp drop\nadd rule inet %s output_guard udp sport @blocked_udp drop\n' "$TABLE" "$TABLE" >> "$batch"
    # 限速链只属于本独立版；既不修改 root qdisc，也不覆盖 SQM/其他服务的 tc 配置。
    while read -r chain; do
        [[ "$chain" =~ ^rate_p[0-9]+$ ]] || continue
        printf 'flush chain inet %s %s\ndelete chain inet %s %s\n' "$TABLE" "$chain" "$TABLE" "$chain" >> "$batch"
    done < <(jq -r '.nftables[]|.chain? // empty|.name' "$snapshot")
    while read -r port proto rate; do
        for counter in "rx_p$port" "tx_p$port"; do
            if ! jq -e --arg name "$counter" 'any(.nftables[];.counter?.name==$name)' "$snapshot" >/dev/null; then
                printf 'add counter inet %s %s\n' "$TABLE" "$counter" >> "$batch"
            fi
        done
        for protocol in tcp udp; do
            [[ "$proto" == both || "$proto" == "$protocol" ]] || continue
            printf 'add rule inet %s input_stats %s dport %s counter name rx_p%s\n' "$TABLE" "$protocol" "$port" "$port" >> "$batch"
            printf 'add rule inet %s output_stats %s sport %s counter name tx_p%s\n' "$TABLE" "$protocol" "$port" "$port" >> "$batch"
        done
        if (( rate > 0 )); then
            bytes=$((rate * 125000))
            printf 'add chain inet %s rate_p%s\nadd rule inet %s rate_p%s limit rate over %s bytes/second burst %s bytes drop\n' \
                "$TABLE" "$port" "$TABLE" "$port" "$bytes" "$bytes" >> "$batch"
            for protocol in tcp udp; do
                [[ "$proto" == both || "$proto" == "$protocol" ]] || continue
                printf 'add rule inet %s output_guard %s sport %s jump rate_p%s\n' "$TABLE" "$protocol" "$port" "$port" >> "$batch"
            done
        fi
    done < <(jq -r '.rules[]|"\(.port) \(.proto) \(.rate_mbps)"' "$state_file")
    # 移除已删除端口的旧计数器，保留其他端口的原始计数。
    while read -r counter; do
        [[ "$counter" =~ ^(rx|tx)_p[0-9]+$ ]] || continue
        port=${counter#*_p}
        if ! jq -e --argjson port "$port" 'any(.rules[];.port==$port)' "$state_file" >/dev/null; then
            printf 'delete counter inet %s %s\n' "$TABLE" "$counter" >> "$batch"
        fi
    done < <(jq -r '.nftables[]|.counter? // empty|.name' "$snapshot")
    nft --check --file "$batch" && nft --file "$batch" || return 1
    rm -f "$RUN_DIR/blocked.signature" || true
    return 0
}

validate_stats() {
    jq -e 'type=="object" and all(.[];
        (.rx|type=="number" and .>=0) and (.tx|type=="number" and .>=0) and
        (.cycle|type=="number" and .>=0) and (.last_rx|type=="number" and .>=0) and
        (.last_tx|type=="number" and .>=0) and (.epoch|type=="string") and
        (.reset_key|type=="string") and (.reset_day|type=="number"))' "$1" >/dev/null
}
load_stats() {
    if [[ -f "$STATS" ]] && validate_stats "$STATS"; then return 0; fi
    if [[ -f "$SAVED_STATS" ]]; then
        validate_stats "$SAVED_STATS" || { error '持久化流量数据损坏，已停止，未清空统计。'; return 1; }
        atomic_copy "$SAVED_STATS" "$STATS"
    elif [[ -e "$STATS" ]]; then
        error '运行时流量数据损坏，已停止，未清空统计。'
        return 1
    else
        printf '{}\n' > "$STATS"
    fi
}
checkpoint_stats() {
    [[ -f "$STATS" ]] || return 0
    validate_stats "$STATS" || return 1
    if [[ -f "$SAVED_STATS" ]] && cmp -s "$STATS" "$SAVED_STATS"; then return 0; fi
    atomic_copy "$STATS" "$SAVED_STATS"
}
period_keys() {
    local year=$1 month=$2 day=$3 days requested threshold previous_year previous_month
    case "$month" in
        4|6|9|11) days=30 ;;
        2) days=28; ((year%4!=0 || (year%100==0 && year%400!=0))) || days=29 ;;
        *) days=31 ;;
    esac
    previous_year=$year; previous_month=$((month-1))
    if ((previous_month==0)); then previous_year=$((year-1)); previous_month=12; fi
    printf '{"0":""'
    for ((requested=1; requested<=31; requested++)); do
        threshold=$requested
        ((threshold<=days)) || threshold=$days
        printf ',"%s":' "$requested"
        if ((day>=threshold)); then printf '"%04d-%02d"' "$year" "$month"
        else printf '"%04d-%02d"' "$previous_year" "$previous_month"; fi
    done
    printf '}\n'
}
calendar_date() {
    local current
    current=$(date '+%Y %m %d') && [[ "$current" =~ ^[0-9]{4}\ (0[1-9]|1[0-2])\ (0[1-9]|[12][0-9]|3[01])$ ]] \
        || { error '无法读取系统日期。'; return 1; }
    printf '%s\n' "$current"
}
stats_tick() {
    local raw next result year month day keys reset today
    today=$(calendar_date) || return 1
    load_stats || return 1
    raw=$(mktemp "$RUN_DIR/raw.XXXXXX") || return 1
    next=$(mktemp "$RUN_DIR/traffic.next.XXXXXX") || { rm -f "$raw"; return 1; }
    result=$(mktemp "$RUN_DIR/result.XXXXXX") || { rm -f "$raw" "$next"; return 1; }
    if ! nft -j list table inet "$TABLE" > "$raw"; then rm -f "$raw" "$next" "$result"; return 1; fi
    read -r year month day <<< "$today"
    keys=$(period_keys "$((10#$year))" "$((10#$month))" "$((10#$day))") || return 1
    if ! jq --slurpfile rules "$STATE" --slurpfile raw "$raw" --argjson keys "$keys" --arg owner "$OWNER:" --arg table "$TABLE" '
        . as $old |
        ([$raw[0].nftables[]|.table? // empty|select(.name==$table)|.comment][0]) as $epoch |
        if (($epoch|type)!="string" or ($epoch|startswith($owner)|not)) then error("unowned nft table") else . end |
        ([$raw[0].nftables[]|.counter? // empty|{key:.name,value:.bytes}]|from_entries) as $counters |
        reduce $rules[0].rules[] as $r ({ports:{},reset:false};
            ($r.port|tostring) as $p |
            ($old[$p] // {rx:0,tx:0,cycle:0,last_rx:0,last_tx:0,epoch:"",reset_key:"",reset_day:0}) as $s |
            ($counters["rx_p"+$p] // 0) as $rx |
            ($counters["tx_p"+$p] // 0) as $tx |
            (if $s.epoch==$epoch and $rx >= $s.last_rx then $rx-$s.last_rx else $rx end) as $drx |
            (if $s.epoch==$epoch and $tx >= $s.last_tx then $tx-$s.last_tx else $tx end) as $dtx |
            $keys[($r.reset_day|tostring)] as $key |
            ($r.reset_day>0 and $s.reset_day==$r.reset_day and $s.reset_key!="" and $key>$s.reset_key) as $reset |
            .reset=(.reset or $reset) |
            .ports[$p]={rx:($s.rx+$drx),tx:($s.tx+$dtx),
                cycle:(if $reset then 0 else $s.cycle+$drx+$dtx end),last_rx:$rx,last_tx:$tx,epoch:$epoch,
                reset_key:(if $s.reset_day==$r.reset_day and $s.reset_key>$key then $s.reset_key else $key end),reset_day:$r.reset_day})
    ' "$STATS" > "$result" \
        || ! jq '.ports' "$result" > "$next" || ! validate_stats "$next" \
        || ! mv -f "$next" "$STATS"; then
        rm -f "$raw" "$next" "$result"
        return 1
    fi
    reset=$(jq -r '.reset' "$result")
    rm -f "$raw" "$result"
    if [[ "$reset" == true ]]; then checkpoint_stats || return 1; fi
}
update_blocks() {
    local desired_tcp desired_udp signature temporary epoch protocol desired
    nft_table_owned || return 1
    desired_tcp=$(blocked_ports tcp) && desired_udp=$(blocked_ports udp) || return 1
    epoch=$(nft -j list table inet "$TABLE" | jq -r '.nftables[]|.table? // empty|.comment') || return 1
    signature="$epoch:$desired_tcp:$desired_udp"
    if [[ -f "$RUN_DIR/blocked.signature" && "$(cat "$RUN_DIR/blocked.signature")" == "$signature" ]]; then return 0; fi
    temporary=$(mktemp "$RUN_DIR/blocks.XXXXXX") || return 1
    : > "$temporary"
    for protocol in tcp udp; do
        if [[ "$protocol" == tcp ]]; then desired=$desired_tcp; else desired=$desired_udp; fi
        printf 'flush set inet %s blocked_%s\n' "$TABLE" "$protocol" >> "$temporary"
        [[ -z "$desired" ]] || printf 'add element inet %s blocked_%s { %s }\n' "$TABLE" "$protocol" "$desired" >> "$temporary"
    done
    if ! nft --check --file "$temporary" || ! nft --file "$temporary"; then rm -f "$temporary"; return 1; fi
    rm -f "$temporary"
    printf '%s\n' "$signature" > "$RUN_DIR/blocked.signature"
}
blocked_ports() {
    jq -r --arg proto "$1" --slurpfile traffic "$STATS" \
        '[.rules[]|select(.proto=="both" or .proto==$proto)|select((.enabled|not) or (.quota_gib>0 and ($traffic[0][(.port|tostring)].cycle // 0)>=.quota_gib*1073741824))|.port]|sort|map(tostring)|join(", ")' "$STATE"
}
prepare_runtime() {
    local directory
    require_owned && validate_state "$STATE" || return 1
    directory=$(mktemp -d "$RUN_DIR/prepare.XXXXXX") || return 1
    if ! apply_nft_rules "$STATE" "$directory" || ! stats_tick || ! update_blocks; then
        rm -rf "$directory"
        return 1
    fi
    rm -rf "$directory"
}
process_parent() { awk '/^PPid:/ {print $2}' "/proc/$1/status" 2>/dev/null; }
stop_owned_child() {
    local pid=$1 parent=$2 attempt
    [[ -n "$pid" && "$(process_parent "$pid")" == "$parent" ]] || return 0
    kill "$pid" 2>/dev/null || true
    for ((attempt=0; attempt<3; attempt++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if [[ "$(process_parent "$pid")" == "$parent" ]]; then kill -KILL "$pid" 2>/dev/null || true; fi
    wait "$pid" 2>/dev/null || true
}
daemon_loop() {
    require_owned || return 1
    mkdir -p "$RUN_DIR" || return 1
    exec 9>"$RUN_DIR/state.lock" || return 1
    wait_lock 30 9 || return 1
    if ! prepare_runtime; then return 1; fi
    flock -u 9 || return 1
    local child="" timer="" elapsed=0 status=0 daemon_pid=$BASHPID
    daemon_cleanup() {
        trap - EXIT INT TERM HUP
        stop_owned_child "$timer" "$daemon_pid"
        stop_owned_child "$child" "$daemon_pid"
        rm -f "$RUN_DIR/realm.pid"
        if flock -n 9; then stats_tick && checkpoint_stats; flock -u 9; fi
    }
    trap daemon_cleanup EXIT
    trap 'exit 0' INT TERM HUP
    if jq -e '.rules|length>0' "$STATE" >/dev/null; then
        (unset REALM_CONF; exec "$BINARY" -c "$CONFIG") 8>&- 9>&- &
        child=$!
        printf '%s\n' "$child" > "$RUN_DIR/realm.pid"
    fi
    while true; do
        sleep 5 & timer=$!
        wait "$timer" || true
        timer=""
        if [[ -n "$child" ]] && ! kill -0 "$child" 2>/dev/null; then
            wait "$child"; status=$?
            error "Realm 退出 ($status)，交由 procd 重试。"
            return 1
        fi
        if flock -n 9; then
            if ! nft_table_owned; then
                if nft list table inet "$TABLE" >/dev/null 2>&1; then return 1; fi
                prepare_runtime || return 1
            fi
            stats_tick && update_blocks || return 1
            elapsed=$((elapsed+5))
            if ((elapsed>=300)); then checkpoint_stats || return 1; elapsed=0; fi
            flock -u 9 || return 1
        fi
    done
}

install_app() {
    claim_namespace "${1:-}" || return 1
    operation install_locked
}
install_locked() (
    local directory latest installed="" output version selected="" old_usable=0 changed=0
    local was_running=0 was_failed=0 was_enabled=0 had_binary=0 had_service=0 had_shortcut=0 had_table=0
    directory=$(mktemp -d "$RUN_DIR/install.XXXXXX") || return 1
    service_running && was_running=1
    service_failed && was_failed=1
    service_enabled && was_enabled=1
    [[ ! -f "$BINARY" ]] || had_binary=1
    [[ ! -f "$SERVICE" ]] || had_service=1
    [[ ! -e "$SHORTCUT" && ! -L "$SHORTCUT" ]] || had_shortcut=1
    nft_table_owned && had_table=1
    if ((had_service)) && ! grep -Fxq "# $OWNER" "$SERVICE"; then error '服务文件归属不匹配。'; return 1; fi
    if [[ -d "$SHORTCUT" && ! -L "$SHORTCUT" ]]; then error 'zf 路径是目录，无法用作快捷命令。'; return 1; fi
    if ((had_shortcut)); then cp -a "$SHORTCUT" "$directory/shortcut.previous" || return 1; fi
    local file index
    local -a install_files=("$BINARY" "$PANEL" "$SERVICE" "$CONFIG")
    for index in "${!install_files[@]}"; do
        file=${install_files[$index]}
        [[ ! -f "$file" ]] || cp -p "$file" "$directory/backup.$index" || return 1
    done
    install_cleanup() {
        local status=$? restore_ok=1
        if ((status!=0 && changed)); then
            flock -u 9 || true
            "$SERVICE" stop >/dev/null 2>&1 || true
            wait_lock 20 9 || restore_ok=0
            rollback_firewall "$directory" || restore_ok=0
            for index in "${!install_files[@]}"; do
                file=${install_files[$index]}
                if [[ -f "$directory/backup.$index" ]]; then
                    atomic_copy "$directory/backup.$index" "$file" || restore_ok=0
                    [[ "$file" == "$CONFIG" ]] || chmod 755 "$file" || restore_ok=0
                else rm -f "$file" || restore_ok=0; fi
            done
            rm -f "$SHORTCUT" || restore_ok=0
            if ((had_shortcut)); then cp -a "$directory/shortcut.previous" "$SHORTCUT" || restore_ok=0; fi
            if ((had_service)); then
                if ((was_enabled)); then "$SERVICE" enable || restore_ok=0
                else "$SERVICE" disable || restore_ok=0; fi
            else
                # 新服务产生的开机链接只指向本独立版文件。
                for file in /etc/rc.d/S??realms /etc/rc.d/K??realms; do
                    [[ ! -L "$file" || "$(readlink "$file")" != ../init.d/realms ]] || rm -f "$file"
                done
            fi
            if ((was_running)); then restart_service || restore_ok=0; fi
            if ((had_binary==0 && had_table==0)) && nft_table_owned; then
                nft delete table inet "$TABLE" || restore_ok=0
            fi
            ((restore_ok)) || error '恢复未完全成功，请使用保留的安装备份检查。'
        fi
        if ((status==0)); then rm -rf "$directory"
        else error "安装未完成，备份/日志: $directory"; fi
        trap - EXIT
        exit "$status"
    }
    trap install_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    assert_firewall_committed || return 1
    validate_state "$STATE" && validate_ports "$STATE" || return 1
    render_config "$STATE" "$directory/realm.json" || return 1
    # 下载/验证可能持续较久，只保留操作锁，不阻塞后台采样和配额监控。
    flock -u 9 || return 1
    latest=$(latest_version)
    if ((had_binary)) && output=$(run_version "$BINARY" 2>/dev/null); then
        old_usable=1
        installed=$(printf '%s\n' "$output" | sed -nE 's/.*realm[[:space:]]+v?([0-9]+\.[0-9]+\.[0-9]+).*/v\1/p' | head -n1)
        if [[ -n "$installed" ]] && version_older "$latest" "$installed"; then
            error "候选 $latest 低于当前 $installed，不执行自动降级。"
            return 1
        fi
    fi
    local -a candidates=("$latest")
    if ((old_usable==0)) && [[ "$latest" != v2.9.1 ]]; then candidates+=(v2.9.1); fi
    for version in "${candidates[@]}"; do
        printf '下载并验证 Realm %s (%s)...\n' "$version" "$TARGET"
        download_candidate "$version" "$directory" || continue
        run_version "$directory/candidate" > "$directory/version.log" 2>&1 || { cat "$directory/version.log" >&2; continue; }
        probe_config "$directory/candidate" "$directory/realm.json" "$directory" || { cat "$directory/probe.log" >&2; continue; }
        selected=$version
        break
    done
    [[ -n "$selected" ]] || { error '没有候选通过运行/配置检查，保留原安装。'; return 1; }
    wait_lock 30 9 || return 1
    validate_ports "$STATE" || return 1
    changed=1
    atomic_copy "$directory/candidate" "$BINARY" && chmod 755 "$BINARY" \
        && atomic_copy "$BUNDLE_SOURCE" "$PANEL" && chmod 755 "$PANEL" \
        && atomic_copy "$directory/realm.json" "$CONFIG" && write_service || return 1
    # 用户要求 zf 始终指向本脚本；只替换入口本身，不改动旧链接的目标文件。
    ln -sfn "$PANEL" "$SHORTCUT" || return 1
    prepare_runtime && checkpoint_stats && sync_firewall "$STATE" "$directory" || return 1
    if ((had_service==0 || was_enabled)); then "$SERVICE" enable || return 1; fi
    if ((had_service==0 || was_running || was_failed)); then restart_service || return 1; fi
    printf 'Realm 安装/更新完成：%s\n' "$selected"
    return 0
)

apply_state() (
    local candidate=$1 directory=$2 was_running=0 changed=0 nft_applied=0 needs_restart=0 restore_ok=1
    service_running && was_running=1
    assert_firewall_committed || return 1
    validate_state "$candidate" && validate_ports "$candidate" || return 1
    render_config "$candidate" "$directory/new.realm.json" || return 1
    flock -u 9 || return 1
    local probe_status=0
    probe_config "$BINARY" "$directory/new.realm.json" "$directory" || probe_status=1
    wait_lock 30 9 || return 1
    ((probe_status==0)) || { cat "$directory/probe.log" >&2; return 1; }
    if ! nft_table_owned; then prepare_runtime || return 1; fi
    stats_tick && checkpoint_stats || return 1
    cp "$STATE" "$directory/rules.previous" && cp "$CONFIG" "$directory/config.previous" \
        && cp "$STATS" "$directory/traffic.previous" || return 1
    cmp -s "$CONFIG" "$directory/new.realm.json" || needs_restart=1
    state_cleanup() {
        local status=$?
        if ((status!=0 && changed && nft_applied)); then
            rollback_firewall "$directory" || restore_ok=0
            atomic_copy "$directory/rules.previous" "$STATE" \
                && atomic_copy "$directory/config.previous" "$CONFIG" || restore_ok=0
            # 已删除后又恢复的端口使用新的 counter，不再减去旧 counter 的基线。
            jq --slurpfile next "$candidate" 'with_entries(.key as $p|if any($next[0].rules[];(.port|tostring)==$p) then . else .value.epoch="" end)' \
                "$directory/traffic.previous" > "$directory/traffic.restore" \
                && atomic_copy "$directory/traffic.restore" "$STATS" || restore_ok=0
            apply_nft_rules "$STATE" "$directory" && stats_tick && update_blocks && checkpoint_stats || restore_ok=0
            if ((was_running && needs_restart)); then restart_service || restore_ok=0; fi
            ((restore_ok)) || error '自动恢复未完全成功，请检查保留的备份。'
        fi
        if ((status!=0)); then error "操作失败，备份/日志: $directory"; fi
        trap - EXIT
        exit "$status"
    }
    trap state_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    changed=1
    apply_nft_rules "$candidate" "$directory" || return 1
    nft_applied=1
    atomic_copy "$candidate" "$STATE" && atomic_copy "$directory/new.realm.json" "$CONFIG" || return 1
    if [[ -n "${migration_from:-}" ]]; then
        jq --arg old "$migration_from" --arg new "$migration_to" \
            'if has($old) then .[$new]=.[$old]|.[$new].epoch=""|.[$new].last_rx=0|.[$new].last_tx=0|del(.[$old]) else . end' \
            "$STATS" > "$directory/traffic.migrated" && atomic_copy "$directory/traffic.migrated" "$STATS" || return 1
    fi
    stats_tick && update_blocks && sync_firewall "$STATE" "$directory" || return 1
    if ((was_running && needs_restart)); then restart_service || return 1; fi
    checkpoint_stats || return 1
    printf '设置完成！\n'
)
change_locked() {
    local action=$1 directory port=${2:-} host=${3:-} remote_port=${4:-} proto=${5:-both} remark=${6:-}
    directory=$(mktemp -d "$RUN_DIR/change.XXXXXX") || return 1
    local candidate="$directory/rules.next"
    local migration_from="" migration_to=""
    case "$action" in
        add)
            jq --argjson p "$port" --arg h "$host" --argjson rp "$remote_port" --arg proto "$proto" --arg remark "$remark" \
                '.rules += [{port:$p,host:$h,remote_port:$rp,proto:$proto,remark:$remark,enabled:true,quota_gib:0,reset_day:0,rate_mbps:0}]' "$STATE" > "$candidate" || return 1 ;;
        edit)
            local new_port=$3
            host=$4; remote_port=$5; proto=${6:-both}; remark=${7:-}
            if [[ "$port" != "$new_port" ]]; then migration_from=$port; migration_to=$new_port; fi
            jq --argjson p "$port" --argjson np "$new_port" --arg h "$host" --argjson rp "$remote_port" --arg proto "$proto" --arg remark "$remark" \
                'if any(.rules[];.port==$p) then .rules|=map(if .port==$p then .port=$np|.host=$h|.remote_port=$rp|.proto=$proto|.remark=$remark else . end) else error("port not found") end' \
                "$STATE" > "$candidate" || return 1 ;;
        delete)
            jq --argjson p "$port" 'if any(.rules[];.port==$p) then .rules|=map(select(.port!=$p)) else error("port not found") end' "$STATE" > "$candidate" || return 1 ;;
        clear) jq '.rules=[]' "$STATE" > "$candidate" || return 1 ;;
        policy)
            jq --argjson p "$port" --argjson q "$host" --argjson day "$remote_port" --argjson rate "$proto" \
                'if any(.rules[];.port==$p) then .rules|=map(if .port==$p then .quota_gib=$q|.reset_day=$day|.rate_mbps=$rate else . end) else error("port not found") end' \
                "$STATE" > "$candidate" || return 1 ;;
        enable|disable)
            jq --argjson p "$port" --arg action "$action" \
                'if any(.rules[];.port==$p) then .rules|=map(if .port==$p then .enabled=($action=="enable") else . end) else error("port not found") end' \
                "$STATE" > "$candidate" || return 1 ;;
        wan) jq --arg zone "$port" '.wan_zone=$zone' "$STATE" > "$candidate" || return 1 ;;
        *) return 1 ;;
    esac
    if apply_state "$candidate" "$directory"; then rm -rf "$directory"; return 0; fi
    return 1
}
reset_locked() {
    local port=$1 mode=$2 temporary year month day keys reset_day key today
    jq -e --argjson p "$port" 'any(.rules[];.port==$p)' "$STATE" >/dev/null || { error '端口不存在。'; return 1; }
    if nft_table_owned; then stats_tick || return 1; else prepare_runtime || return 1; fi
    reset_day=$(jq -r --argjson p "$port" '.rules[]|select(.port==$p)|.reset_day' "$STATE") || return 1
    today=$(calendar_date) || return 1
    read -r year month day <<< "$today"
    keys=$(period_keys "$((10#$year))" "$((10#$month))" "$((10#$day))") || return 1
    key=$(jq -r --arg day "$reset_day" '.[$day]' <<< "$keys") || return 1
    temporary=$(mktemp "$RUN_DIR/reset.XXXXXX") || return 1
    if ! jq --arg p "$port" --arg mode "$mode" --arg key "$key" '.[$p].cycle=0|.[$p].reset_key=$key|if $mode=="all" then .[$p].rx=0|.[$p].tx=0 else . end' "$STATS" > "$temporary" \
        || ! mv -f "$temporary" "$STATS"; then rm -f "$temporary"; return 1; fi
    update_blocks && checkpoint_stats || return 1
    printf '端口 %s：%s\n' "$port" "$(if [[ "$mode" == all ]]; then echo '累计和周期统计已手动清零'; else echo '仅重置周期额度，累计统计保留'; fi)"
}
control_locked() {
    local action=$1 status=0
    case "$action" in
        start) prepare_runtime && checkpoint_stats || return 1; restart_service ;;
        stop)
            if nft_table_owned; then stats_tick && checkpoint_stats || return 1; fi
            flock -u 9 || return 1
            "$SERVICE" stop || status=1
            wait_lock 20 9 || return 1
            return "$status" ;;
    esac
}

show_status_locked() {
    local running=stopped
    if nft_table_owned; then stats_tick && update_blocks || return 1; else load_stats || return 1; fi
    service_running && running=running
    printf '\nRealm %s | 状态: %s | WAN: %s\n' "$VERSION" "$running" "$(jq -r '.wan_zone' "$STATE")"
    jq -r --slurpfile t "$STATS" '
        def gib: ((./1073741824*100|floor)/100|tostring)+" GiB";
        .rules[]|(.port|tostring) as $p|($t[0][$p] // {rx:0,tx:0,cycle:0}) as $s|
        "[\($p)] \(.remark)  \(.proto) -> \(.host):\(.remote_port)\n  出↑ \($s.tx|gib) 入↓ \($s.rx|gib) 累计 \(($s.rx+$s.tx)|gib) 本周期 \($s.cycle|gib)\n  \(if (.enabled|not) then "手动关闭" elif .quota_gib>0 and $s.cycle>=.quota_gib*1073741824 then "额度耗尽" else "开启" end) 配额=\(.quota_gib)GiB(0不限) 月重置日=\(.reset_day)(0关闭) 限速=\(.rate_mbps)Mbps(0不限)"
    ' "$STATE"
    printf '\n'
}
watch_status() (
    local answer=""
    trap 'exit 0' INT TERM
    while true; do
        printf '\033[H\033[2J'
        operation show_status_locked || return 1
        if read -r -t 5 -p '每5秒刷新，输入0回车返回: ' answer; then
            [[ "$answer" != 0 ]] || return 0
        elif [[ ! -t 0 ]]; then return 0; fi
    done
)

uninstall_locked() {
    local directory was_running=0 was_enabled=0
    directory=$(mktemp -d "$RUN_DIR/uninstall.XXXXXX") || return 1
    service_running && was_running=1
    service_enabled && was_enabled=1
    if nft_table_owned; then stats_tick && checkpoint_stats || return 1; fi
    jq '.rules=[]' "$STATE" > "$directory/empty.json" || return 1
    # 先确认能移除自有放行规则，再停止/删除服务；其他 UCI section 不动。
    if ! sync_firewall "$directory/empty.json" "$directory"; then return 1; fi
    if ! control_locked stop || ! "$SERVICE" disable; then
        rollback_firewall "$directory" || true
        ((was_enabled==0)) || "$SERVICE" enable || true
        ((was_running==0)) || restart_service || true
        return 1
    fi
    if nft list table inet "$TABLE" >/dev/null 2>&1; then
        if ! nft_table_owned || ! nft delete table inet "$TABLE"; then
            rollback_firewall "$directory" || true
            ((was_enabled==0)) || "$SERVICE" enable || true
            ((was_running==0)) || restart_service || true
            error "未完成卸载，文件保留: $directory"
            return 1
        fi
    fi
    [[ "$(readlink "$SHORTCUT")" != "$PANEL" ]] || rm -f "$SHORTCUT" || return 1
    grep -Fxq "# $OWNER" "$SERVICE" && rm -f "$SERVICE" || return 1
    # 路径固定且拒绝符号链接，只删除带本安装 owner 标记的目录。
    owned_installation || return 1
    [[ "$CONF_DIR" != / && "$HOME_DIR" != / && "$RUN_DIR" != / ]] || return 1
    rm -rf "$CONF_DIR" "$HOME_DIR" "$RUN_DIR" || return 1
    printf '卸载完成。\n'
}
decimal() {
    [[ "$1" =~ ^[0-9]{1,9}$ ]] || { error '请输入非负整数。'; return 1; }
    printf '%d\n' "$((10#$1))"
}
require_port() { [[ "$1" =~ ^[0-9]+$ ]] && ((10#$1>=1 && 10#$1<=65535)); }
confirm_uninstall() {
    local answer
    read -r -p '卸载脚本并删除转发规则和统计？输入 yes 确认: ' answer
    [[ "$answer" == yes ]] || return 0
    operation uninstall_locked
}
help_text() {
    cat <<'EOF'
Realm 转发管理
  zf                         交互菜单
  zf install [WAN区域名]      安装，首次可指定区域（默认 wan）
  zf update                  更新 Realm
  zf status                  规则、累计统计和周期用量
  zf watch                   每5秒刷新统计，0返回
  zf add 端口 主机 目标端口 [both|tcp|udp] [备注]
  zf edit 旧端口 新端口 主机 目标端口 [both|tcp|udp] [备注]
  zf delete 端口              删除一条规则
  zf policy 端口 配额GiB 重置日 限速Mbps
                             各项 0 表示取消，重置日范围 1—31
  zf enable|disable 端口      手动开关，不解除配额封停
  zf reset-cycle 端口         只恢复周期额度，累计统计保留
  zf reset 端口               手动清空周期和累计统计
  zf wan 区域名               更换允许入站的防火墙区域
  zf start|stop               启停转发服务
  zf boot on|off              设置开机启动
  zf logs                     查看服务日志
  zf uninstall                卸载脚本
限速为出口按端口的 nftables policing，超额丢包，不覆盖现有 SQM/tc。
EOF
}
openwrt_menu_section() {
    printf '\n\033[0;32m===================================================\033[0m\n\n'
    printf '\033[0;33m ---- %s ----\033[0m\n\n' "$1"
}
openwrt_menu_unavailable() { error '当前系统不支持此功能。'; }
openwrt_rules_menu() {
    local choice
    while true; do
        openwrt_menu_section '管理 realm 规则'
        printf ' 1. 查看 realm 规则\n\n 2. 删除 realm 规则\n\n 3. 清空所有 realm 规则\n\n 4. 卸载 realm\n\n 0. 返回主菜单\n\n'
        read -r -p '请输入选项 [0-4]: ' choice || return 0
        case "$choice" in
            1) dispatch status ;;
            2) openwrt_menu_action 3 ;;
            3) openwrt_menu_action 10 ;;
            4) openwrt_menu_unavailable ;;
            0) return 0 ;;
            *) error '选项无效。' ;;
        esac
    done
}
openwrt_traffic_menu() {
    local choice
    while true; do
        operation show_status_locked || return 1
        openwrt_menu_section '端口流量监控与限制 (Traffic Monitor)'
        printf ' 1. 刷新统计\n\n 2. 设置流量限制\n\n 3. 设置端口限速\n\n 4. 端口管理\n\n 5. 重置流量统计数据\n\n 6. 设置 Telegram 通知\n\n 0. 返回上一页\n\n'
        read -r -p '选项[0-6]: ' choice || return 0
        case "$choice" in
            1) watch_status ;;
            2|3) openwrt_menu_action 5 ;;
            4) openwrt_menu_action 6 ;;
            5) openwrt_menu_action 7 ;;
            6) openwrt_menu_unavailable ;;
            0) return 0 ;;
            *) error '选项无效。' ;;
        esac
    done
}
openwrt_script_menu() {
    local choice status
    while true; do
        openwrt_menu_section '脚本管理'
        printf ' 1. 更新脚本\n\n 2. 卸载脚本\n\n 3. 服务管理\n\n 0. 返回\n\n'
        read -r -p '请输入选项 [0-3]: ' choice || return 0
        case "$choice" in
            1) openwrt_menu_unavailable ;;
            2)
                status=0
                openwrt_menu_action 11 || status=$?
                [[ "$status" != 10 ]] || return 10 ;;
            3) openwrt_menu_action 9 ;;
            0) return 0 ;;
            *) error '选项无效。' ;;
        esac
    done
}
interactive_menu() {
    local choice status
    local green=$'\033[0;32m' yellow=$'\033[0;33m' red=$'\033[0;31m' plain=$'\033[0m' running
    while true; do
        running="${red}stopped${plain}"
        if service_running; then running="${green}running${plain}"; fi
        printf '\n%s========= 转发脚本 Script v%s By Shinyuz =========%s\n\n' "$green" "$VERSION" "$plain"
        printf ' realm: %s\n\n' "$running"
        printf ' iptables: \033[0;37m不支持\033[0m\n\n'
        printf '%s===================================================%s\n\n' "$green" "$plain"
        printf '%s ---- realm 管理 ------%s\n\n' "$yellow" "$plain"
        printf ' 1. 添加 realm 转发规则\n\n'
        printf ' 2. 修改 realm 规则\n\n'
        printf ' 3. 管理 realm 规则\n\n'
        printf ' 4. 安装/更新 realm\n\n'
        printf '%s ---- iptables 管理 ----%s\n\n' "$yellow" "$plain"
        printf ' 5. 添加 iptables 转发规则\n\n'
        printf ' 6. 管理 iptables 规则\n\n'
        printf ' 7. 安装/更新 iptables\n\n'
        printf '%s\n\n' '------------------------------'
        printf ' 8. 端口流量使用情况\n\n'
        printf ' 9. 脚本管理\n\n'
        printf ' 0. 退出脚本\n\n'
        read -r -p '请输入选项 [0-9]: ' choice || return 0
        case "$choice" in
            1|2) openwrt_menu_action "$choice" ;;
            3) openwrt_rules_menu ;;
            4) openwrt_menu_action 8 ;;
            5|6|7) openwrt_menu_unavailable ;;
            8) openwrt_traffic_menu ;;
            9)
                status=0
                openwrt_script_menu || status=$?
                [[ "$status" != 10 ]] || return 0 ;;
            0) return 0 ;;
            *) error '选项无效。' ;;
        esac
    done
}
openwrt_menu_action() {
    local choice=$1 port host remote_port proto remark old new_port q day rate answer entry
    case "$choice" in
        1)
            read -r -p '本地端口: ' port
            read -r -p '目标 IP/域名: ' host
            read -r -p '目标端口: ' remote_port
            read -r -p '协议 both/tcp/udp [both]: ' proto
            read -r -p '备注: ' remark
            dispatch add "$port" "$host" "$remote_port" "${proto:-both}" "$remark" ;;
        2)
            operation show_status_locked
            read -r -p '修改哪个本地端口: ' old
            entry=$(jq -c --arg p "$old" '.rules[]|select((.port|tostring)==$p)' "$STATE")
            [[ -n "$entry" ]] || { error '端口不存在。'; return 1; }
            read -r -p "新本地端口 [$old]: " new_port
            read -r -p "目标主机 [$(jq -r '.host' <<< "$entry")]: " host
            read -r -p "目标端口 [$(jq -r '.remote_port' <<< "$entry")]: " remote_port
            read -r -p "协议 [$(jq -r '.proto' <<< "$entry")]: " proto
            read -r -p "备注 [$(jq -r '.remark' <<< "$entry")]: " remark
            dispatch edit "$old" "${new_port:-$old}" "${host:-$(jq -r '.host' <<< "$entry")}" \
                "${remote_port:-$(jq -r '.remote_port' <<< "$entry")}" "${proto:-$(jq -r '.proto' <<< "$entry")}" "${remark:-$(jq -r '.remark' <<< "$entry")}" ;;
        3) read -r -p '删除哪个端口: ' port; dispatch delete "$port" ;;
        4) watch_status ;;
        5)
            read -r -p '本地端口: ' port
            entry=$(jq -c --arg p "$port" '.rules[]|select((.port|tostring)==$p)' "$STATE")
            [[ -n "$entry" ]] || { error '端口不存在。'; return 1; }
            read -r -p "配额 GiB，0不限 [$(jq -r '.quota_gib' <<< "$entry")]: " q
            read -r -p "每月重置日，0关闭 [$(jq -r '.reset_day' <<< "$entry")]: " day
            printf '限速使用 nft 丢弃超额包，不修改 SQM/tc。\n'
            read -r -p "限速 Mbps，0不限 [$(jq -r '.rate_mbps' <<< "$entry")]: " rate
            dispatch policy "$port" "${q:-$(jq -r '.quota_gib' <<< "$entry")}" \
                "${day:-$(jq -r '.reset_day' <<< "$entry")}" "${rate:-$(jq -r '.rate_mbps' <<< "$entry")}" ;;
        6)
            read -r -p '本地端口: ' port
            read -r -p '打开输入 on，关闭输入 off: ' answer
            case "$answer" in on) dispatch enable "$port";; off) dispatch disable "$port";; *) error '请输入 on/off。';; esac ;;
        7)
            read -r -p '本地端口: ' port
            read -r -p '1.仅重置周期额度  2.清空累计和周期统计: ' answer
            case "$answer" in 1) dispatch reset-cycle "$port";; 2) dispatch reset "$port";; esac ;;
        8) install_dependencies && install_app ;;
        9)
            read -r -p 'start/stop/boot-on/boot-off/logs/wan: ' answer
            case "$answer" in
                start|stop|logs) dispatch "$answer" ;;
                boot-on) dispatch boot on ;;
                boot-off) dispatch boot off ;;
                wan) read -r -p 'WAN 防火墙区域名: ' answer; dispatch wan "$answer" ;;
            esac ;;
        10) read -r -p '清空全部转发和统计？输入 yes: ' answer; [[ "$answer" != yes ]] || operation change_locked clear ;;
        11) confirm_uninstall || return 1; owned_installation || return 10 ;;
        0) return 0 ;;
        *) error '选项无效。' ;;
    esac
}

dispatch() {
    local action=${1:-menu} port new_port remote_port q day rate host
    case "$action" in
        menu) interactive_menu ;;
        status) operation show_status_locked ;;
        watch) watch_status ;;
        add)
            [[ $# -ge 4 && $# -le 6 ]] || { help_text; return 1; }
            port=$(decimal "$2") && remote_port=$(decimal "$4") || return 1
            require_port "$port" && require_port "$remote_port" || { error '端口范围为 1—65535。'; return 1; }
            host=${3#\[}; host=${host%\]}
            operation change_locked add "$port" "$host" "$remote_port" "${5:-both}" "${6:-}" ;;
        edit)
            [[ $# -ge 5 && $# -le 7 ]] || { help_text; return 1; }
            port=$(decimal "$2") && new_port=$(decimal "$3") && remote_port=$(decimal "$5") || return 1
            require_port "$port" && require_port "$new_port" && require_port "$remote_port" || return 1
            host=${4#\[}; host=${host%\]}
            operation change_locked edit "$port" "$new_port" "$host" "$remote_port" "${6:-both}" "${7:-}" ;;
        delete|enable|disable|reset|reset-cycle)
            [[ $# == 2 ]] || return 1
            port=$(decimal "$2") && require_port "$port" || return 1
            case "$action" in
                reset) operation reset_locked "$port" all ;;
                reset-cycle) operation reset_locked "$port" cycle ;;
                *) operation change_locked "$action" "$port" ;;
            esac ;;
        policy)
            [[ $# == 5 ]] || return 1
            port=$(decimal "$2") && q=$(decimal "$3") && day=$(decimal "$4") && rate=$(decimal "$5") || return 1
            require_port "$port" && ((q<=1000000 && day<=31 && rate<=100000)) || { error '配额、重置日或速率越界。'; return 1; }
            operation change_locked policy "$port" "$q" "$day" "$rate" ;;
        wan) [[ $# == 2 ]] && operation change_locked wan "$2" ;;
        start|stop) operation control_locked "$action" ;;
        boot) case "${2:-}" in on) operation "$SERVICE" enable;; off) operation "$SERVICE" disable;; *) return 1;; esac ;;
        logs) logread | awk -v app="$APP" 'index($0,app)' | tail -n 80 ;;
        uninstall) confirm_uninstall ;;
        help|-h|--help) help_text ;;
        *) help_text; return 1 ;;
    esac
}

main() {
    require_openwrt || return 1
    case "${1:-menu}" in
        install|update) install_dependencies && install_app "${2:-}" ;;
        daemon) daemon_loop ;;
        help|-h|--help) help_text ;;
        menu)
            if ! installation_ready; then install_dependencies && install_app || return 1; fi
            dispatch menu ;;
        *) require_owned && dispatch "$@" ;;
    esac
}
# END OPENWRT IMPLEMENTATION
main "$@"
)

# 在初始化任何 Linux 路径、快捷命令或服务前选择运行分支。
if nf_is_openwrt; then
    nf_openwrt_main "$@"
    exit "$?"
fi

# BEGIN LINUX IMPLEMENTATION
# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
WHITE='\033[0;37m'
PLAIN='\033[0m'
BLUE='\033[0;36m' 

# 路径定义
REALM_PATH="/usr/local/bin/realm"
REALM_CONFIG="/etc/realm/config.toml"
REALM_SERVICE="/etc/systemd/system/realm.service"
REMARK_FILE="/etc/realm/remarks.txt" 
SCRIPT_PATH=$(readlink -f "$0")
TRAFFIC_DIR="/etc/realm"
TRAFFIC_LOCK_FILE="/run/lock/forwarding-traffic.lock"
TG_CONF="$TRAFFIC_DIR/tg_notify.conf"
MONITOR_SERVICE="/etc/systemd/system/forwarding-traffic.service"
MONITOR_TIMER="/etc/systemd/system/forwarding-traffic.timer"
RESET_UNIT_DIR="/etc/systemd/system"

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "\n${RED}错误：请使用 root 用户运行此脚本！${PLAIN}\n"
        exit 1
    fi
}

check_arch() {
    ARCH=$(uname -m)
    case $ARCH in
        x86_64)  REALM_ARCH="x86_64-unknown-linux-gnu" ;;
        aarch64) REALM_ARCH="aarch64-unknown-linux-gnu" ;;
        *)       echo -e "\n${RED}不支持的架构: $ARCH${PLAIN}"; return 1 ;;
    esac
}

detect_install_os() {
    local ID VERSION_ID VERSION_CODENAME UBUNTU_CODENAME
    [[ -r "${1:-/etc/os-release}" ]] || { echo "无法读取系统发行版信息。" >&2; return 1; }
    # shellcheck disable=SC1090
    . "${1:-/etc/os-release}"
    INSTALL_OS=$ID
    INSTALL_OS_VERSION=$VERSION_ID
    INSTALL_CODENAME=${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}
    case "$INSTALL_OS" in
        debian)
            # 代号与版本必须一致，不能使用会随发行版变化的 stable 别名。
            local expected=""
            case "${VERSION_ID%%.*}" in
                11) expected=bullseye ;;
                12) expected=bookworm ;;
                13) expected=trixie ;;
            esac
            if [[ -n "$expected" ]]; then
                [[ -z "$INSTALL_CODENAME" || "$INSTALL_CODENAME" == "$expected" ]] || {
                    echo "Debian 版本与代号不一致，已停止安装。" >&2; return 1;
                }
                INSTALL_CODENAME=$expected
            fi
            INSTALL_FAMILY=apt ;;
        ubuntu) INSTALL_FAMILY=apt ;;
        rhel|centos|rocky|almalinux|fedora|ol|amzn) INSTALL_FAMILY=rpm ;;
        *) echo "暂不支持自动安装此发行版: $INSTALL_OS" >&2; return 1 ;;
    esac
    if [[ "$INSTALL_FAMILY" == apt && ! "$INSTALL_CODENAME" =~ ^[a-z][a-z0-9]*$ ]]; then
        echo "无法确定当前发行版的软件源代号，已停止安装。" >&2
        return 1
    fi
    if [[ "$INSTALL_FAMILY" == apt ]]; then
        case "$INSTALL_CODENAME" in
            stable|oldstable|oldoldstable|testing|unstable|sid)
                echo "软件源必须使用明确的发行版代号，拒绝使用 $INSTALL_CODENAME。" >&2
                return 1 ;;
        esac
    fi
}

require_install_systemd() {
    if ! command -v systemctl >/dev/null 2>&1 || ! systemctl show-environment >/dev/null 2>&1; then
        echo -e "${RED}当前环境没有可用的 systemd，无法安装本脚本所需的服务。${PLAIN}" >&2
        return 1
    fi
}

write_install_apt_sources() {
    local source_file=$1 source_kind=$2 mirror security arch
    arch=$(dpkg --print-architecture) || return 1
    if [[ "$INSTALL_OS" == debian ]]; then
        if [[ "$source_kind" == official ]]; then
            mirror=https://deb.debian.org/debian
            security=https://security.debian.org/debian-security
        else
            mirror=https://mirrors.tuna.tsinghua.edu.cn/debian
            security=https://mirrors.tuna.tsinghua.edu.cn/debian-security
        fi
        printf 'deb %s %s main\ndeb %s %s-updates main\ndeb %s %s-security main\n' \
            "$mirror" "$INSTALL_CODENAME" "$mirror" "$INSTALL_CODENAME" \
            "$security" "$INSTALL_CODENAME" > "$source_file"
    else
        if [[ "$source_kind" == official ]]; then
            if [[ "$arch" == amd64 || "$arch" == i386 ]]; then
                mirror=https://archive.ubuntu.com/ubuntu
                security=https://security.ubuntu.com/ubuntu
            else
                mirror=https://ports.ubuntu.com/ubuntu-ports
                security=$mirror
            fi
        else
            mirror=https://mirrors.tuna.tsinghua.edu.cn/ubuntu
            [[ "$arch" == amd64 || "$arch" == i386 ]] || mirror+="-ports"
            security=$mirror
        fi
        printf 'deb %s %s main universe\ndeb %s %s-updates main universe\ndeb %s %s-security main universe\n' \
            "$mirror" "$INSTALL_CODENAME" "$mirror" "$INSTALL_CODENAME" \
            "$security" "$INSTALL_CODENAME" > "$source_file"
    fi
    # 极简系统可能尚未安装 CA；仅包管理器的引导源使用 HTTP，仍强制验证仓库签名。
    if [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        sed -i 's@https://@http://@g' "$source_file" || return 1
    fi
}

# 首次安装和更新共用同一条发行版内的安装路径，不跨发行版拉取依赖。
install_distribution_packages() (
    set -o pipefail
    detect_install_os || return 1
    if command -v flock >/dev/null 2>&1; then
        mkdir -p /run/lock || return 1
        exec 201>/run/lock/forwarding-packages.lock || return 1
        flock -n 201 || { echo "另一个依赖安装正在进行。" >&2; return 1; }
    fi
    local work_dir source_kind prepared=0 policy_changed=0 policy_stage=""
    local policy=/usr/sbin/policy-rc.d
    local unit unit_state
    local -a guarded_units=(netfilter-persistent iptables ip6tables nftables realm) unit_states=()
    for unit in "${guarded_units[@]}"; do
        unit_state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
        unit_states+=("${unit_state:-not-found}")
    done
    work_dir=$(mktemp -d /tmp/forwarding-packages.XXXXXX) || return 1
    package_install_cleanup() {
        local status=$? unit_index=0 previous_state current_state guarded_unit
        [[ -z "$policy_stage" ]] || rm -f "$policy_stage"
        if (( policy_changed )); then
            if [[ -e "$work_dir/policy.original" || -L "$work_dir/policy.original" ]]; then
                mv -f "$work_dir/policy.original" "$policy" || status=1
            else
                rm -f "$policy" || status=1
            fi
        fi
        # policy-rc.d 不阻止 deb-systemd-helper 设置开机启动，因此另外恢复原开机状态。
        for guarded_unit in "${guarded_units[@]}"; do
            previous_state=${unit_states[$unit_index]}
            current_state=$(systemctl is-enabled "$guarded_unit" 2>/dev/null) || true
            if [[ "$previous_state" == disabled || "$previous_state" == not-found ]]; then
                if [[ "$current_state" == enabled || "$current_state" == enabled-runtime ]]; then
                    systemctl disable "$guarded_unit" >/dev/null 2>&1 || status=1
                fi
            elif [[ "$previous_state" == enabled && "$current_state" != enabled ]]; then
                systemctl enable "$guarded_unit" >/dev/null 2>&1 || status=1
            fi
            ((unit_index+=1))
        done
        if (( status == 0 )); then
            rm -rf "$work_dir"
        else
            echo "软件包安装未完成，诊断文件保留在: $work_dir" >&2
        fi
        trap - EXIT
        exit "$status"
    }
    trap package_install_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    if [[ "$INSTALL_FAMILY" == apt ]]; then
        command -v apt-get >/dev/null 2>&1 || return 1
        # dpkg 的服务启动动作通过 policy-rc.d 拦截，避免重载现有防火墙和计数器。
        # 原有策略对其他服务仍生效，安装结束（包括失败/信号退出）后恢复。
        if [[ -e "$policy" || -L "$policy" ]]; then
            cp -a "$policy" "$work_dir/policy.original" || return 1
            if [[ -x "$policy" ]]; then
                cp -pL "$policy" "$work_dir/policy.delegate" || return 1
            fi
        fi
        cat > "$work_dir/policy.new" <<EOF
#!/bin/sh
for arg in "\$@"; do
    case "\$arg" in
        netfilter-persistent|netfilter-persistent.service|iptables|iptables.service|ip6tables|ip6tables.service|nftables|nftables.service|realm|realm.service) exit 101 ;;
    esac
done
if [ -x "$work_dir/policy.delegate" ]; then
    exec "$work_dir/policy.delegate" "\$@"
fi
exit 0
EOF
        chmod 755 "$work_dir/policy.new" || return 1
        # 使用 dpkg 自己的锁串行化包安装；本脚本的外层安装锁防止策略文件竞争。
        policy_stage=$(mktemp /usr/sbin/.forwarding-policy.XXXXXX) || return 1
        install -m 0755 "$work_dir/policy.new" "$policy_stage" || return 1
        policy_changed=1
        mv -f "$policy_stage" "$policy" || return 1
        policy_stage=""
        local -a apt_opts
        for source_kind in official mirror; do
            mkdir -p "$work_dir/$source_kind/lists/partial" || return 1
            chmod 755 "$work_dir" "$work_dir/$source_kind" "$work_dir/$source_kind/lists"
            write_install_apt_sources "$work_dir/$source_kind/sources.list" "$source_kind" || return 1
            apt_opts=(-o "Dir::Etc::sourcelist=$work_dir/$source_kind/sources.list"
                      -o 'Dir::Etc::sourceparts=-'
                      -o "Dir::State::lists=$work_dir/$source_kind/lists"
                      -o 'APT::Update::Error-Mode=any' -o 'Acquire::Retries=1'
                      -o 'APT::Get::AllowUnauthenticated=false'
                      -o 'Acquire::AllowInsecureRepositories=false'
                      -o 'Acquire::AllowDowngradeToInsecureRepositories=false'
                      -o 'DPkg::Lock::Timeout=60' -o 'Dpkg::Options::=--force-confold')
            echo "使用 $INSTALL_OS $INSTALL_OS_VERSION ($INSTALL_CODENAME) 软件源: $source_kind"
            if apt-get "${apt_opts[@]}" update 2>&1 | tee -a "$work_dir/packages.log" \
                && apt-get "${apt_opts[@]}" --simulate --no-remove install "$@" 2>&1 | tee -a "$work_dir/packages.log" \
                && apt-get "${apt_opts[@]}" --download-only --no-remove -y install "$@" 2>&1 | tee -a "$work_dir/packages.log"; then
                prepared=1
                break
            fi
            echo "索引、依赖检查或下载失败，尝试同发行版备用源。" >&2
        done
        (( prepared )) || return 1
        # 已开始执行 dpkg 时不再重试另一个源，避免掩盖部分安装失败。
        DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 \
            apt-get "${apt_opts[@]}" --no-download --no-remove -y install "$@" 2>&1 | tee -a "$work_dir/packages.log" || return 1
    else
        if command -v dnf >/dev/null 2>&1; then
            dnf -y install "$@" 2>&1 | tee -a "$work_dir/packages.log" || return 1
        elif command -v yum >/dev/null 2>&1; then
            yum -y install "$@" 2>&1 | tee -a "$work_dir/packages.log" || return 1
        else
            echo "未找到当前系统的包管理器。" >&2
            return 1
        fi
    fi
)

ensure_install_tools() {
    local tool missing=0 route_package=iproute2
    [[ "$INSTALL_FAMILY" != rpm ]] || route_package=iproute
    for tool in wget curl tar gzip timeout flock diff ss; do
        command -v "$tool" >/dev/null 2>&1 || missing=1
    done
    [[ -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt ]] || missing=1
    if (( missing )); then
        install_distribution_packages ca-certificates wget curl tar gzip coreutils util-linux diffutils "$route_package" || return 1
    fi
}

set_shortcut() {
    if [[ -d /usr/bin/zf && ! -L /usr/bin/zf ]]; then
        echo -e "${RED}/usr/bin/zf 是目录，无法设置快捷命令。${PLAIN}" >&2
        return 1
    fi
    # 直接从 /usr/bin/zf 这个普通脚本执行时保留本文件，避免建立自指链接。
    if [[ "$SCRIPT_PATH" != /usr/bin/zf ]]; then
        ln -sfn "$SCRIPT_PATH" /usr/bin/zf || return 1
    fi
    chmod +x "$SCRIPT_PATH" || return 1
    echo -e "${GREEN}快捷键 'zf' 已设置成功！以后输入 zf 即可打开面板。${PLAIN}"
}

enable_forwarding() {
    local config_tmp
    config_tmp=$(mktemp /tmp/forwarding-sysctl.XXXXXX) || return 1
    echo "net.ipv4.ip_forward = 1" > "$config_tmp"
    # 部分 VPS 没有 IPv6 sysctl，IPv4 转发仍应可以正常安装。
    if sysctl -n net.ipv6.conf.all.forwarding >/dev/null 2>&1; then
        echo "net.ipv6.conf.all.forwarding = 1" >> "$config_tmp"
    fi
    if ! sysctl -p "$config_tmp" || ! install -D -m 0644 "$config_tmp" /etc/sysctl.d/ip_forward.conf; then
        rm -f "$config_tmp"
        echo "启用内核转发失败，请检查系统权限。" >&2
        return 1
    fi
    rm -f "$config_tmp"
}

check_status() {
    if systemctl is-active --quiet realm; then
        realm_status="${GREEN}running${PLAIN}"
    else
        realm_status="${RED}stopped${PLAIN}"
    fi

    # iptables 是内核规则管理工具，不需要重启持久化服务才能使用。
    if command -v iptables >/dev/null 2>&1 && iptables -w 2 -t nat -S >/dev/null 2>&1; then
        iptables_status="${GREEN}running${PLAIN}"
    else
        iptables_status="${RED}stopped${PLAIN}"
    fi
}

update_script() (
    echo -e "\n${YELLOW}正在检查更新...${PLAIN}"
    echo ""
    local tmp_dir stage="" update_url updated=0 update_status
    local raw_url="https://raw.githubusercontent.com/Shinyuz/net-forwarder/main/forwarding.sh"
    tmp_dir=$(mktemp -d /tmp/forwarding-update.XXXXXX) || return 1
    script_update_cleanup() {
        local status=$?
        [[ -z "$stage" ]] || rm -f "$stage"
        rm -rf "$tmp_dir"
        trap - EXIT
        exit "$status"
    }
    trap script_update_cleanup EXIT
    for update_url in "$raw_url" "https://ghproxy.net/$raw_url" "https://gh-proxy.com/$raw_url"; do
        rm -f "$tmp_dir/forwarding.sh"
        if wget -q -T 15 -t 2 -O "$tmp_dir/forwarding.sh" "$update_url" \
            && head -n 1 "$tmp_dir/forwarding.sh" | grep -qx '#!/bin/bash' \
            && grep -Fxq '# BEGIN PLATFORM DETECTION' "$tmp_dir/forwarding.sh" \
            && grep -Fxq '# BEGIN OPENWRT IMPLEMENTATION' "$tmp_dir/forwarding.sh" \
            && grep -Fxq '# BEGIN LINUX IMPLEMENTATION' "$tmp_dir/forwarding.sh" \
            && bash -n "$tmp_dir/forwarding.sh"; then
            updated=1
            break
        fi
        echo -e "${YELLOW}更新源不可用，尝试下一源...${PLAIN}"
    done
    if ((updated==0)); then echo -e "${RED}所有更新源均失败。${PLAIN}"; return 1; fi
    cp -p "$SCRIPT_PATH" "$tmp_dir/previous.sh" || return 1
    stage=$(mktemp "${SCRIPT_PATH}.update.XXXXXX") || return 1
    cp -p "$SCRIPT_PATH" "$stage" && cat "$tmp_dir/forwarding.sh" > "$stage" \
        && chmod +x "$stage" && mv -f "$stage" "$SCRIPT_PATH" || return 1
    stage=""
    # 更新到原来的持久路径，再启动；zf 和后台任务不指向下载临时目录。
    if /bin/bash "$SCRIPT_PATH"; then update_status=0; else update_status=$?; fi
    if ((update_status!=0)); then
        stage=$(mktemp "${SCRIPT_PATH}.restore.XXXXXX") || return 1
        cp -p "$tmp_dir/previous.sh" "$stage" && mv -f "$stage" "$SCRIPT_PATH" || return 1
        stage=""
        echo -e "${RED}更新后的脚本异常退出，已恢复原文件。${PLAIN}" >&2
    fi
    return "$update_status"
)

init_remark_file() {
    mkdir -p /etc/realm
    if [ ! -f "$REMARK_FILE" ]; then
        touch "$REMARK_FILE"
    fi
}

get_realm_remark() {
    local port=$1
    local content=$(grep "^$port|" "$REMARK_FILE" | cut -d'|' -f2)
    if [ -z "$content" ]; then
        echo "无"
    else
        echo "$content"
    fi
}

set_realm_remark() {
    local port=$1
    local content=$2
    init_remark_file
    sed -i "/^$port|/d" "$REMARK_FILE"
    if [ -n "$content" ]; then
        echo "$port|$content" >> "$REMARK_FILE"
    fi
}

del_realm_remark() {
    local port=$1
    init_remark_file
    sed -i "/^$port|/d" "$REMARK_FILE"
}

get_latest_version() {
    local version
    version=$(wget -qO- -T 3 -t 1 "https://api.github.com/repos/zhboner/realm/releases/latest" \
        | sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)
    if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        echo "无法获取最新版本，将验证保底候选 v2.9.1。" >&2
        echo "v2.9.1"
    else
        echo "$version"
    fi
}

lock_installation() {
    mkdir -p /run/lock || return 1
    exec 200>/run/lock/forwarding-install.lock || return 1
    flock -n 200 || { echo "另一个安装或更新正在进行，请稍后重试。" >&2; return 1; }
}

realm_binary_usable() {
    command -v timeout >/dev/null 2>&1 && timeout -k 2 10 "$1" --version
}

normalize_realm_config() {
    sed -E \
        -e 's/^([[:space:]]*)network[[:space:]]*=[[:space:]]*"tcp"([[:space:]]*(#.*)?)$/\1network = { no_tcp = false, use_udp = false }\2/' \
        -e 's/^([[:space:]]*)network[[:space:]]*=[[:space:]]*"udp"([[:space:]]*(#.*)?)$/\1network = { no_tcp = true, use_udp = true }\2/' \
        -e 's/^([[:space:]]*)network[[:space:]]*=[[:space:]]*"tcp\+udp"([[:space:]]*(#.*)?)$/\1network = { no_tcp = false, use_udp = true }\2/' "$1" > "$2"
}

replace_realm_config() {
    local source=$1 target temporary
    target=$(readlink -f "$REALM_CONFIG") || return 1
    temporary=$(mktemp "${target}.new.XXXXXX") || return 1
    if [[ -f "$target" ]]; then
        cp -p "$target" "$temporary" && cat "$source" > "$temporary" || { rm -f "$temporary"; return 1; }
    else
        install -m 0644 "$source" "$temporary" || { rm -f "$temporary"; return 1; }
    fi
    mv -f "$temporary" "$target" || { rm -f "$temporary"; return 1; }
}

realm_protocol_from_network() {
    local line=$1 no_tcp=${2:-false} use_udp=${3:-false}
    case "$line" in
        *'"tcp"'*) echo tcp; return ;;
        *'"udp"'*) echo udp; return ;;
    esac
    if [[ "$line" =~ no_tcp[[:space:]]*=[[:space:]]*(true|false) ]]; then no_tcp=${BASH_REMATCH[1]}; fi
    if [[ "$line" =~ use_udp[[:space:]]*=[[:space:]]*(true|false) ]]; then use_udp=${BASH_REMATCH[1]}; fi
    if [[ "$no_tcp" == true ]]; then echo udp
    elif [[ "$use_udp" == false ]]; then echo tcp
    else echo tcp+udp; fi
}

download_realm_candidate() {
    local version=$1 target=$2 work_dir=$3 url raw_url member
    raw_url="https://github.com/zhboner/realm/releases/download/$version/realm-$target.tar.gz"
    for url in "$raw_url" "https://gh-proxy.com/$raw_url" "https://ghproxy.net/$raw_url"; do
        rm -f "$work_dir/realm.tar.gz" "$work_dir/candidate"
        if ! wget -q -T 15 -t 2 -O "$work_dir/realm.tar.gz" "$url"; then
            continue
        fi
        # 只读取预期二进制，不把归档中的其他路径写入系统。
        member=$(tar -tzf "$work_dir/realm.tar.gz" 2>/dev/null | awk '$0=="realm" || $0=="./realm" {print; exit}')
        [[ -n "$member" ]] || continue
        if tar -xOzf "$work_dir/realm.tar.gz" "$member" > "$work_dir/candidate" \
            && [[ -s "$work_dir/candidate" ]] && chmod 755 "$work_dir/candidate"; then
            return 0
        fi
    done
    return 1
}

probe_realm_config() {
    local binary=$1 config=$2 work_dir=$3 status
    # 使用现有完整配置解析，但监听临时回环端口，不争抢运行中的转发端口。
    sed -E 's/^([[:space:]]*listen[[:space:]]*=[[:space:]]*)"[^"]*"/\1"127.0.0.1:0"/' \
        "$config" > "$work_dir/probe.toml" || return 1
    if ! grep -Eq '^[[:space:]]*\[\[endpoints\]\]' "$config"; then
        printf '\n[[endpoints]]\nlisten = "127.0.0.1:0"\nremote = "127.0.0.1:9"\n' >> "$work_dir/probe.toml"
    fi
    if env -u REALM_CONF timeout -k 2 3 "$binary" -c "$work_dir/probe.toml" > "$work_dir/probe.log" 2>&1; then
        status=0
    else
        status=$?
    fi
    # 正常运行到 timeout 才视为通过；解析错误、运行库错误或提前退出都拒绝。
    [[ "$status" == 124 ]]
}

wait_realm_service() {
    local first_pid second_pid
    systemctl is-active --quiet realm || return 1
    first_pid=$(systemctl show realm -p MainPID --value) || return 1
    [[ "$first_pid" =~ ^[1-9][0-9]*$ ]] || return 1
    sleep 3
    systemctl is-active --quiet realm || return 1
    second_pid=$(systemctl show realm -p MainPID --value) || return 1
    [[ "$first_pid" == "$second_pid" ]] && realm_listeners_ready "$second_pid"
}

realm_listeners_ready() {
    local pid=$1 sockets i protocol port
    sockets=$(ss -H -lntup) || return 1
    get_realm_rules
    for i in "${!r_lport[@]}"; do
        port=${r_lport[$i]}
        for protocol in tcp udp; do
            [[ "${r_proto[$i]}" == tcp+udp || "${r_proto[$i]}" == "$protocol" ]] || continue
            if ! awk -v p="$port" -v proto="$protocol" -v pid="$pid" '
                $1==proto { address=$5; sub(/.*:/,"",address); if(address==p && index($0,"pid="pid",")>0) found=1 }
                END {exit !found}' <<< "$sockets"; then return 1; fi
        done
    done
}

install_realm() (
    require_install_systemd && detect_install_os && check_arch && ensure_install_tools && lock_installation || return 1
    echo -e "\n${YELLOW}正在安装/更新 realm ($INSTALL_OS $INSTALL_OS_VERSION, $ARCH)...${PLAIN}"
    local work_dir config_source latest version target selected="" stage=""
    local installed_output="" installed_version="" old_usable=0
    local config_needs_migration=0 config_modified=0
    local had_binary=0 had_config=0 had_service=0 was_active=0 was_enabled=0 was_failed=0 changed=0
    work_dir=$(mktemp -d /tmp/realm-install.XXXXXX) || return 1
    [[ ! -e "$REALM_PATH" ]] || had_binary=1
    [[ ! -e "$REALM_CONFIG" && ! -L "$REALM_CONFIG" ]] || had_config=1
    [[ ! -e "$REALM_SERVICE" ]] || had_service=1
    systemctl is-active --quiet realm && was_active=1
    systemctl is-enabled --quiet realm && was_enabled=1
    systemctl is-failed --quiet realm && was_failed=1
    realm_install_cleanup() {
        local status=$? restore_ok=1 restore_stage
        if (( status != 0 && changed )); then
            if [[ -f "$REALM_SERVICE" ]]; then systemctl stop realm >/dev/null 2>&1 || restore_ok=0; fi
            if (( had_binary )); then
                restore_stage=$(mktemp "${REALM_PATH}.restore.XXXXXX") || restore_ok=0
                if [[ -n "$restore_stage" ]]; then
                    cp -p "$work_dir/realm.previous" "$restore_stage" \
                        && mv -f "$restore_stage" "$REALM_PATH" || restore_ok=0
                    rm -f "$restore_stage"
                fi
            else
                rm -f "$REALM_PATH" || restore_ok=0
            fi
            if ((had_config)); then
                if ((config_modified)); then replace_realm_config "$work_dir/config.previous" || restore_ok=0; fi
            else rm -f "$REALM_CONFIG" || restore_ok=0; fi
            if (( had_service == 0 )); then
                systemctl disable realm >/dev/null 2>&1 || true
                rm -f "$REALM_SERVICE" || restore_ok=0
            fi
            systemctl daemon-reload || restore_ok=0
            if (( was_enabled )); then
                systemctl enable realm >/dev/null 2>&1 || restore_ok=0
            else
                systemctl disable realm >/dev/null 2>&1 || true
            fi
            if (( was_active )); then
                systemctl restart realm && wait_realm_service || restore_ok=0
            fi
            if (( restore_ok )); then
                echo "更新失败，已恢复原程序、配置及服务启停状态。" >&2
            else
                echo "自动恢复未完全成功，请使用保留的旧程序和日志检查服务。" >&2
            fi
        fi
        [[ -z "$stage" ]] || rm -f "$stage"
        if (( status == 0 )); then
            rm -rf "$work_dir"
        else
            echo "realm 安装未完成，旧程序备份及诊断文件: $work_dir" >&2
        fi
        trap - EXIT
        exit "$status"
    }
    trap realm_install_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    if (( had_binary )); then
        cp -p "$REALM_PATH" "$work_dir/realm.previous" || return 1
        if installed_output=$(realm_binary_usable "$REALM_PATH" 2>/dev/null); then
            old_usable=1
            installed_version=$(printf '%s\n' "$installed_output" | sed -nE 's/.*realm[[:space:]]+v?([0-9]+\.[0-9]+\.[0-9]+).*/v\1/p' | head -n 1)
        fi
    fi
    config_source=$REALM_CONFIG
    if ((had_config)); then
        cp -p "$REALM_CONFIG" "$work_dir/config.previous" || return 1
        config_source="$work_dir/config.toml"
        normalize_realm_config "$REALM_CONFIG" "$config_source" || return 1
        cmp -s "$REALM_CONFIG" "$config_source" || config_needs_migration=1
    else
        config_source="$work_dir/config.toml"
        cat > "$config_source" <<'EOF'
[dns]
mode = "ipv4_and_ipv6"
protocol = "tcp_and_udp"
nameservers = ["1.1.1.1:53", "1.0.0.1:53"]
min_ttl = 600
max_ttl = 3600
cache_size = 256

[network]
use_udp = true
zero_copy = true
fast_open = false
tcp_timeout = 300
udp_timeout = 30
send_proxy = false
send_proxy_version = 2
accept_proxy = false
accept_proxy_timeout = 5
EOF
    fi
    latest=$(get_latest_version)
    if [[ -n "$installed_version" && "$latest" != "$installed_version" ]] \
        && [[ "$(printf '%s\n%s\n' "$latest" "$installed_version" | sort -V | head -n 1)" == "$latest" ]]; then
        echo "候选 $latest 低于当前可用版本 $installed_version，保留原安装，取消自动降级。" >&2
        return 1
    fi
    local -a versions=("$latest")
    # 首次安装/修复损坏程序才尝试保底旧版本；正常更新失败时保留原可用版本。
    if (( old_usable == 0 )) && [[ "$latest" != v2.9.1 ]]; then versions+=(v2.9.1); fi
    for version in "${versions[@]}"; do
        # musl 不依赖系统 glibc 版本；GNU 仅在这台机器实际执行成功时才采用。
        for target in "${REALM_ARCH%-gnu}-musl" "$REALM_ARCH"; do
            echo "正在验证 realm $version ($target)..."
            if ! download_realm_candidate "$version" "$target" "$work_dir"; then
                echo "下载源不可用或该构建不存在，尝试下一个候选。" >&2
                continue
            fi
            if ! realm_binary_usable "$work_dir/candidate" > "$work_dir/version.log" 2>&1; then
                cat "$work_dir/version.log" >&2
                echo "该构建无法在当前系统运行，尝试下一个候选。" >&2
                continue
            fi
            if ! probe_realm_config "$work_dir/candidate" "$config_source" "$work_dir"; then
                tail -n 15 "$work_dir/probe.log" >&2
                echo "该版本未通过配置启动检查，尝试下一个候选。" >&2
                continue
            fi
            selected="$version ($target)"
            break 2
        done
    done
    [[ -n "$selected" ]] || { echo "所有候选均未通过兼容检查，原安装保持不变。" >&2; return 1; }
    mkdir -p "$(dirname "$REALM_PATH")" "$(dirname "$REALM_CONFIG")" "$(dirname "$REALM_SERVICE")" || return 1
    stage=$(mktemp "${REALM_PATH}.new.XXXXXX") || return 1
    install -m 0755 "$work_dir/candidate" "$stage" || return 1
    changed=1
    # 原子替换，避免覆盖正在运行的可执行文件时产生 Text file busy。
    mv -f "$stage" "$REALM_PATH" || return 1
    stage=""
    if ((had_config==0 || config_needs_migration)); then
        config_modified=1
        replace_realm_config "$config_source" || return 1
    fi
    if (( had_service == 0 )); then
        cat > "$REALM_SERVICE" <<EOF
[Unit]
Description=realm Forwarding Service
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=$REALM_PATH -c $REALM_CONFIG
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    fi
    systemctl daemon-reload || return 1
    if (( had_service == 0 || was_enabled )); then systemctl enable realm || return 1; fi
    if grep -Eq '^[[:space:]]*\[\[endpoints\]\]' "$REALM_CONFIG"; then
        if (( was_active || was_failed || had_binary == 0 )); then
            if ! systemctl restart realm || ! wait_realm_service; then
                journalctl -u realm -n 30 --no-pager > "$work_dir/service.log" 2>&1
                cat "$work_dir/service.log" >&2
                return 1
            fi
        fi
    elif (( was_active )); then
        systemctl stop realm || return 1
    fi
    init_remark_file || return 1
    echo -e "${GREEN}realm 安装/更新完成: $selected${PLAIN}"
    if ! grep -Eq '^[[:space:]]*\[\[endpoints\]\]' "$REALM_CONFIG"; then
        echo "兼容检查通过；尚无转发规则，添加规则后将启动服务。"
    elif (( was_active == 0 && was_failed == 0 && had_binary )); then
        echo "兼容检查通过；保留原先停止的服务状态。"
    fi
    return 0
)

add_realm_rule() {
    echo -e "\n${YELLOW}添加 realm 转发规则${PLAIN}\n"

    read -p "请输入本地监听端口: " lport
    echo ""
    read -p "请输入目标 IP/域名: " rip
    echo ""
    read -p "请输入目标端口: " rport
    echo ""
    read -p "请输入备注名称: " remarks
    echo ""
    
    echo "请选择转发协议:"
    echo ""
    echo "1. TCP + UDP"
    echo ""
    echo "2. 仅 TCP"
    echo ""
    echo "3. 仅 UDP"
    echo ""
    read -p "请输入选项 [1-3 回车默认1]: " net_choice
    echo ""

    if [[ -z "$lport" || -z "$rip" || -z "$rport" ]]; then
        echo -e "${RED}输入不能为空！${PLAIN}"
        return
    fi

    if [ ! -s "$REALM_CONFIG" ] || ! grep -q "\[network\]" "$REALM_CONFIG"; then
        rebuild_realm_config
    fi
    
    config_block="[[endpoints]]\nlisten = \"[::]:$lport\"\nremote = \"$rip:$rport\""
    
    case "$net_choice" in
        2) 
            config_block="$config_block\nnetwork = { no_tcp = false, use_udp = false }"
            msg_proto="仅 TCP"
            ;;
        3) 
            config_block="$config_block\nnetwork = { no_tcp = true, use_udp = true }"
            msg_proto="仅 UDP"
            ;;
        *) 
            config_block="$config_block\n# network = \"tcp+udp\"" 
            msg_proto="TCP + UDP"
            ;;
    esac

    echo -e "$config_block" >> $REALM_CONFIG
    
    if [ -n "$remarks" ]; then
        set_realm_remark "$lport" "$remarks"
    fi
    
    systemctl restart realm
    init_nftables
    
    echo -e "${GREEN}规则已添加 ($msg_proto) 并重启服务！${PLAIN}"
}

get_realm_rules() {
    r_lport=(); r_ip=(); r_port=(); r_proto=()
    [[ -f "$REALM_CONFIG" ]] || return 0
    local line val global_no_tcp=false global_use_udp=false global_network=0
    local endpoint_network=0 curr_no_tcp curr_use_udp
    # 全局配置可以写在 endpoints 后面，先读取全局协议默认值。
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line%%#*}
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        if [[ "$line" == '[network]' ]]; then global_network=1
        elif [[ "$line" == \[* ]]; then global_network=0; fi
        if ((global_network)); then
            if [[ "$line" =~ ^no_tcp[[:space:]]*=[[:space:]]*(true|false) ]]; then global_no_tcp=${BASH_REMATCH[1]}; fi
            if [[ "$line" =~ ^use_udp[[:space:]]*=[[:space:]]*(true|false) ]]; then global_use_udp=${BASH_REMATCH[1]}; fi
        fi
    done < "$REALM_CONFIG"
    curr_lport=""; curr_ip=""; curr_port=""; curr_proto="tcp"; in_block=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line%%#*}
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        if [[ "$line" == '[[endpoints]]' ]]; then
            if ((in_block)); then
                r_lport+=("$curr_lport"); r_ip+=("$curr_ip"); r_port+=("$curr_port"); r_proto+=("$curr_proto")
            fi
            in_block=1; endpoint_network=0
            curr_lport=""; curr_ip=""; curr_port=""
            curr_no_tcp=$global_no_tcp; curr_use_udp=$global_use_udp
            curr_proto=$(realm_protocol_from_network '' "$curr_no_tcp" "$curr_use_udp")
        elif ((in_block)); then
            if [[ "$line" =~ ^\[endpoints[[:space:]]*\.[[:space:]]*network\]$ ]]; then
                endpoint_network=1
            elif [[ "$line" == \[* ]]; then
                endpoint_network=0
            elif [[ "$line" =~ ^listen[[:space:]]*= ]]; then
                val=${line#*=}; val=${val//[[:space:]]/}; val=${val//\"/}; val=${val//\'/}
                curr_lport=${val##*:}
            elif [[ "$line" =~ ^remote[[:space:]]*= ]]; then
                val=${line#*=}; val=${val//[[:space:]]/}; val=${val//\"/}; val=${val//\'/}
                curr_port=${val##*:}; curr_ip=${val%:*}
            elif [[ "$line" =~ ^network[[:space:]]*= ]]; then
                curr_proto=$(realm_protocol_from_network "$line" "$global_no_tcp" "$global_use_udp")
            elif ((endpoint_network)); then
                if [[ "$line" =~ ^no_tcp[[:space:]]*=[[:space:]]*(true|false) ]]; then curr_no_tcp=${BASH_REMATCH[1]}; fi
                if [[ "$line" =~ ^use_udp[[:space:]]*=[[:space:]]*(true|false) ]]; then curr_use_udp=${BASH_REMATCH[1]}; fi
                curr_proto=$(realm_protocol_from_network '' "$curr_no_tcp" "$curr_use_udp")
            fi
        fi
    done < "$REALM_CONFIG"
    if ((in_block)); then
        r_lport+=("$curr_lport"); r_ip+=("$curr_ip"); r_port+=("$curr_port"); r_proto+=("$curr_proto")
    fi
    return 0
}

show_realm_list() {
    get_realm_rules
    init_remark_file
    if [ ${#r_lport[@]} -eq 0 ]; then
        echo -e "${YELLOW}目前没有任何规则。${PLAIN}"
        return 1
    fi
    
    echo -e "${YELLOW}当前 realm 规则列表：${PLAIN}"
    echo ""
    for ((i=0; i<${#r_lport[@]}; i++)); do
        p_show="${r_proto[$i]}"
        if [[ "$p_show" == "tcp+udp" ]]; then
            p_str="TCP + UDP"
        else
            p_str="${p_show^^}"
        fi
        
        curr_remark=$(get_realm_remark "${r_lport[$i]}")
        
        echo -e "${GREEN}[$((i+1))]${PLAIN} 备注: ${BLUE}${curr_remark}${PLAIN}"
        echo -e "    协议: ${YELLOW}${p_str}${PLAIN}  本地: [::]:${r_lport[$i]}  -->  目标: ${r_ip[$i]}:${r_port[$i]}"
        echo "" 
    done
    return 0
}

view_realm_rules() {
    echo ""
    show_realm_list
    if [ $? -ne 0 ]; then
        echo ""
        read -p "按回车键继续..."
        return
    fi

    echo "0. 返回上一级"
    echo ""
    read -p "请输入选项 [0]: " choice
    if [[ "$choice" != "0" ]]; then
        echo ""
    fi
}

delete_realm_rule() {
    while true; do
        echo -e "\n${YELLOW}删除 realm 规则${PLAIN}"
        echo ""
        
        show_realm_list
        if [ $? -ne 0 ]; then
            echo ""
            read -p "按回车键继续..."
            return
        fi

        echo "0. 返回上一级"
        echo ""
        
        read -p "请输入选项 [0-${#r_lport[@]}]: " num
        
        if [[ "$num" == "0" ]]; then return; fi
        
        echo "" 

        if [[ ! "$num" =~ ^[0-9]+$ ]] || [ "$num" -lt 1 ] || [ "$num" -gt "${#r_lport[@]}" ]; then
            echo -e "${RED}请输入正确的序号！${PLAIN}\n"
            read -p "按回车键重试..."
            continue
        fi
        
        idx=$((num-1))
        del_port="${r_lport[$idx]}"

        del_realm_remark "$del_port"

        # 清理该端口的所有附加状态 (修复: 原来只删规则，但 limit/限速/timer/counter 都没清)
        if [[ -n "$del_port" ]]; then
            systemctl disable --now "realm-reset-${del_port}.timer" >/dev/null 2>&1
            rm -f "/etc/systemd/system/realm-reset-${del_port}.service"
            rm -f "/etc/systemd/system/realm-reset-${del_port}.timer"
            rm -f "$TRAFFIC_DIR/limit_${del_port}.conf"
            rm -f "$TRAFFIC_DIR/limit_rate_${del_port}.conf"
            rm -f "$TRAFFIC_DIR/traffic_total_${del_port}.conf"
            rm -f "$TRAFFIC_DIR/manual_block_${del_port}.conf"
            systemctl daemon-reload
            nft_del_rule realm_block input          tcp dport "$del_port" drop
            nft_del_rule realm_block input          udp dport "$del_port" drop
            nft_del_rule realm_stats input_counter  tcp dport "$del_port" counter
            nft_del_rule realm_stats output_counter tcp sport "$del_port" counter
            nft_del_rule realm_stats input_counter  udp dport "$del_port" counter
            nft_del_rule realm_stats output_counter udp sport "$del_port" counter
            local dev
            dev=$(ip route | awk '/default/ {print $5; exit}')
            if [[ -n "$dev" ]]; then
                tc filter del dev "$dev" parent 1:0 protocol ip prio 1 u32 match ip sport "$del_port" 0xffff >/dev/null 2>&1
                tc class  del dev "$dev" parent 1:1 classid "1:$(printf "%x" "$del_port")" >/dev/null 2>&1
            fi
        fi

        unset 'r_lport[idx]'
        unset 'r_ip[idx]'
        unset 'r_port[idx]'
        unset 'r_proto[idx]'
        # 重建索引 (修复: unset 后数组有空洞，rebuild 要按顺序重新编号)
        r_lport=("${r_lport[@]}")
        r_ip=("${r_ip[@]}")
        r_port=("${r_port[@]}")
        r_proto=("${r_proto[@]}")

        rebuild_realm_config
        systemctl restart realm
        init_nftables

        echo -e "${GREEN}规则已删除！${PLAIN}\n"
        read -p "按回车键继续..."
    done
}

edit_realm_rule() {
    while true; do
        echo -e "\n${YELLOW}修改 realm 规则${PLAIN}"
        echo ""
        
        show_realm_list
        if [ $? -ne 0 ]; then
            echo ""
            read -p "按回车键继续..."
            return
        fi
        
        echo "0. 返回主菜单"
        echo ""
        
        read -p "请输入选项 [0-${#r_lport[@]}]: " num
        
        if [[ "$num" == "0" ]]; then return; fi
        
        echo ""

        if [[ ! "$num" =~ ^[0-9]+$ ]] || [ "$num" -lt 1 ] || [ "$num" -gt "${#r_lport[@]}" ]; then
            echo -e "${RED}请输入正确的序号！${PLAIN}\n"
            read -p "按回车键重试..."
            continue
        fi
        
        idx=$((num-1))
        old_remark=$(get_realm_remark "${r_lport[$idx]}")
        
        echo -e "正在修改第 ${GREEN}$num${PLAIN} 条规则 (直接回车保持原值):"
        echo ""
        
        read -p "本地监听端口 (当前: ${r_lport[$idx]}): " new_lport
        echo ""
        read -p "目标 IP/域名 (当前: ${r_ip[$idx]}): " new_ip
        echo ""
        read -p "目标端口 (当前: ${r_port[$idx]}): " new_port
        echo ""
        
        read -p "备注名称 (当前: $old_remark): " new_remark
        echo ""
        
        curr_proto_raw="${r_proto[$idx]}"
        if [[ "$curr_proto_raw" == "tcp+udp" ]]; then
            curr_proto_disp="TCP + UDP"
        else
            curr_proto_disp="${curr_proto_raw^^}"
        fi
        
        echo "协议 (当前: $curr_proto_disp)"
        echo ""
        echo "1. TCP + UDP"
        echo ""
        echo "2. 仅 TCP"
        echo ""
        echo "3. 仅 UDP"
        echo ""
        
        read -p "请输入选项 [1-3 回车保持原协议]: " new_proto_choice
        echo ""
        
        [[ -z "$new_lport" ]] && new_lport=${r_lport[$idx]}
        [[ -z "$new_ip" ]] && new_ip=${r_ip[$idx]}
        [[ -z "$new_port" ]] && new_port=${r_port[$idx]}
        
        if [[ -z "$new_proto_choice" ]]; then
            case "$curr_proto_raw" in tcp) new_proto_choice=2;; udp) new_proto_choice=3;; *) new_proto_choice=1;; esac
        fi
        
        case "$new_proto_choice" in
            1) new_proto="tcp+udp" ;;
            2) new_proto="tcp" ;;
            3) new_proto="udp" ;;
            *) new_proto="tcp+udp" ;; 
        esac
        
        if [[ "${r_lport[$idx]}" != "$new_lport" ]]; then
            del_realm_remark "${r_lport[$idx]}"
            if [[ -z "$new_remark" && "$old_remark" != "无" ]]; then
                set_realm_remark "$new_lport" "$old_remark"
            elif [[ -n "$new_remark" ]]; then
                set_realm_remark "$new_lport" "$new_remark"
            fi
        else
             if [[ -n "$new_remark" ]]; then
                set_realm_remark "$new_lport" "$new_remark"
             fi
        fi

        r_lport[$idx]=$new_lport
        r_ip[$idx]=$new_ip
        r_port[$idx]=$new_port
        r_proto[$idx]=$new_proto
        
        rebuild_realm_config
        systemctl restart realm
        
        echo -e "${GREEN}规则已修改并生效！${PLAIN}\n"
        read -p "按回车键继续..."
    done
}

rebuild_realm_config() {
    > $REALM_CONFIG
    
    cat >> $REALM_CONFIG <<EOF
[dns]
mode = "ipv4_and_ipv6"
protocol = "tcp_and_udp"
nameservers = ["1.1.1.1:53", "1.0.0.1:53"]
min_ttl = 600
max_ttl = 3600
cache_size = 256

[network]
use_udp = true
zero_copy = true
fast_open = false
tcp_timeout = 300
udp_timeout = 30
send_proxy = false
send_proxy_version = 2
accept_proxy = false
accept_proxy_timeout = 5

EOF

    for i in "${!r_lport[@]}"; do
        echo "[[endpoints]]" >> $REALM_CONFIG
        echo "listen = \"[::]:${r_lport[$i]}\"" >> $REALM_CONFIG
        echo "remote = \"${r_ip[$i]}:${r_port[$i]}\"" >> $REALM_CONFIG
        
        if [[ "${r_proto[$i]}" == "tcp" ]]; then
            echo "network = { no_tcp = false, use_udp = false }" >> $REALM_CONFIG
        elif [[ "${r_proto[$i]}" == "udp" ]]; then
            echo "network = { no_tcp = true, use_udp = true }" >> $REALM_CONFIG
        else
            echo "# network = \"tcp+udp\"" >> $REALM_CONFIG
        fi
        echo "" >> $REALM_CONFIG
    done
}

send_tg_msg() {
    if [[ -f "$TG_CONF" ]]; then
        source "$TG_CONF"
        if [[ -n "$TG_BOT_TOKEN" && -n "$TG_CHAT_ID" ]]; then
            curl -s --connect-timeout 5 --max-time 10 -X POST "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" -d chat_id="${TG_CHAT_ID}" -d text="$1" >/dev/null 2>&1
        fi
    fi
}

ensure_block_chain() {
    if ! nft list table inet realm_block >/dev/null 2>&1; then
        nft add table inet realm_block
        nft add chain inet realm_block input { type filter hook input priority -300 \; }
    fi
}

# ---------- nft 精确匹配 helper (修复端口前缀误匹配 bug) ----------
# 用法: nft_has_rule <table> <chain> <proto> <dir> <port> <action>
#   proto: tcp|udp   dir: dport|sport   action: drop|counter
nft_has_rule() {
    local table=$1 chain=$2 proto=$3 dir=$4 port=$5 action=$6
    nft -a list chain inet "$table" "$chain" 2>/dev/null | \
        awk -v p="$proto" -v d="$dir" -v port="$port" -v a="$action" '
            { for (i=1; i<=NF; i++) {
                if ($i==p && $(i+1)==d && $(i+2)==port && $(i+3)==a) { found=1; exit }
              } }
            END { exit !found }
        '
}

# 用法: nft_del_rule <table> <chain> <proto> <dir> <port> <action>
nft_del_rule() {
    local table=$1 chain=$2 proto=$3 dir=$4 port=$5 action=$6
    local handle
    while true; do
        handle=$(nft -a list chain inet "$table" "$chain" 2>/dev/null | \
            awk -v p="$proto" -v d="$dir" -v port="$port" -v a="$action" '
                { for (i=1; i<=NF; i++) {
                    if ($i==p && $(i+1)==d && $(i+2)==port && $(i+3)==a) { print $NF; exit }
                  } }
            ')
        [[ -z "$handle" ]] && break
        nft delete rule inet "$table" "$chain" handle "$handle" 2>/dev/null || break
    done
}

# 读取指定端口 counter 的字节数 (bytes)
nft_counter_bytes() {
    local table=$1 chain=$2 proto=$3 dir=$4 port=$5
    nft list chain inet "$table" "$chain" 2>/dev/null | \
        awk -v p="$proto" -v d="$dir" -v port="$port" '
            { for (i=1; i<=NF; i++) {
                if ($i==p && $(i+1)==d && $(i+2)==port && $(i+3)=="counter") {
                    for (j=i+4; j<=NF; j++) if ($j=="bytes") { print $(j+1); exit }
                }
              } }
        '
}

lock_linux_traffic() {
    [[ "${TRAFFIC_LOCK_HELD:-0}" != 1 ]] || return 0
    mkdir -p "$(dirname "$TRAFFIC_LOCK_FILE")" || return 1
    exec 199>"$TRAFFIC_LOCK_FILE" || return 1
    if ! flock -w 20 199; then exec 199>&-; return 1; fi
    TRAFFIC_LOCK_HELD=1
}

unlock_linux_traffic() {
    [[ "${TRAFFIC_LOCK_HELD:-0}" == 1 ]] || return 0
    flock -u 199 || return 1
    exec 199>&-
    TRAFFIC_LOCK_HELD=0
}

init_nftables() {
    local had_traffic_lock=${TRAFFIC_LOCK_HELD:-0}
    lock_linux_traffic || return 1
    # 1. 建立基础表和链（如果不存在）
    if ! nft list table inet realm_stats >/dev/null 2>&1; then
        nft add table inet realm_stats
        nft add chain inet realm_stats input_counter { type filter hook input priority 0 \; }
        nft add chain inet realm_stats output_counter { type filter hook output priority 0 \; }
    fi

    # 2. 自动扫描当前配置文件中的所有端口并添加监控规则
    get_realm_rules
    if [ ${#r_lport[@]} -gt 0 ]; then
        for port in "${r_lport[@]}"; do
            if [[ "$port" =~ ^[0-9]+$ ]]; then
                nft_has_rule realm_stats input_counter  tcp dport "$port" counter || nft add rule inet realm_stats input_counter  tcp dport "$port" counter
                nft_has_rule realm_stats output_counter tcp sport "$port" counter || nft add rule inet realm_stats output_counter tcp sport "$port" counter
                nft_has_rule realm_stats input_counter  udp dport "$port" counter || nft add rule inet realm_stats input_counter  udp dport "$port" counter
                nft_has_rule realm_stats output_counter udp sport "$port" counter || nft add rule inet realm_stats output_counter udp sport "$port" counter
            fi
        done
    fi
    if [[ "$had_traffic_lock" != 1 ]]; then unlock_linux_traffic || return 1; fi
}

get_port_traffic() (
    lock_linux_traffic || return 1
    local port=$1
    nft_has_rule realm_stats input_counter  tcp dport "$port" counter || nft add rule inet realm_stats input_counter  tcp dport "$port" counter
    nft_has_rule realm_stats output_counter tcp sport "$port" counter || nft add rule inet realm_stats output_counter tcp sport "$port" counter
    nft_has_rule realm_stats input_counter  udp dport "$port" counter || nft add rule inet realm_stats input_counter  udp dport "$port" counter
    nft_has_rule realm_stats output_counter udp sport "$port" counter || nft add rule inet realm_stats output_counter udp sport "$port" counter
    local rx_tcp tx_tcp rx_udp tx_udp rx tx
    rx_tcp=$(nft_counter_bytes realm_stats input_counter  tcp dport "$port")
    tx_tcp=$(nft_counter_bytes realm_stats output_counter tcp sport "$port")
    rx_udp=$(nft_counter_bytes realm_stats input_counter  udp dport "$port")
    tx_udp=$(nft_counter_bytes realm_stats output_counter udp sport "$port")
    rx=$(( ${rx_tcp:-0} + ${rx_udp:-0} ))
    tx=$(( ${tx_tcp:-0} + ${tx_udp:-0} ))
    echo "${rx:-0} ${tx:-0}"
)

# 自动重置前的历史累计值只用于展示；配额仍使用当前周期的 nft counter。
get_port_total_traffic() {
    local port=$1 rx=$2 tx=$3 history_rx=0 history_tx=0
    local history_file="$TRAFFIC_DIR/traffic_total_${port}.conf"
    if [[ -f "$history_file" ]]; then
        read -r history_rx history_tx < "$history_file"
        [[ "$history_rx" =~ ^[0-9]+$ ]] || history_rx=0
        [[ "$history_tx" =~ ^[0-9]+$ ]] || history_tx=0
    fi
    echo "$((rx + history_rx)) $((tx + history_tx))"
}

save_port_total_traffic() {
    local port=$1 rx tx total_rx total_tx history_tmp
    read -r rx tx <<< "$(get_port_traffic "$port")"
    read -r total_rx total_tx <<< "$(get_port_total_traffic "$port" "$rx" "$tx")"
    mkdir -p "$TRAFFIC_DIR" || return 1
    history_tmp=$(mktemp "$TRAFFIC_DIR/.traffic_total_${port}.XXXXXX") || return 1
    if ! printf '%s %s\n' "$total_rx" "$total_tx" > "$history_tmp" \
        || ! mv -f "$history_tmp" "$TRAFFIC_DIR/traffic_total_${port}.conf"; then
        rm -f "$history_tmp"
        return 1
    fi
}

format_bytes() {
    local b=$1
    if [[ $b -lt 1024 ]]; then
        echo "${b} B"
    elif [[ $b -lt 1048576 ]]; then
        echo "$((b/1024)) KB"
    elif [[ $b -lt 1073741824 ]]; then
        echo "$((b/1048576)) MB"
    else
        echo "$((b/1073741824)) GB"
    fi
}

get_visual_length() {
    local s=$1
    local c=$(echo -e "$s" | sed "s/\x1B\[[0-9;]*[a-zA-Z]//g")
    echo $(( ${#c} + ( $(echo -n "$c" | wc -c) - ${#c} ) / 2 ))
}

get_padding() {
    local length=$1
    if [[ -z "$length" || ! "$length" =~ ^[0-9]+$ ]]; then length=1; fi
    if [[ "$length" -lt 1 ]]; then length=1; fi
    printf "%${length}s" ""
}

center_line() {
    local s=$1
    local cols
    cols=$(tput cols 2>/dev/null)
    if [[ -z "$cols" || ! "$cols" =~ ^[0-9]+$ ]]; then
        cols=100
    fi
    local len=$(get_visual_length "$s")
    local pad=$(( (cols - len) / 2 ))
    if [[ "$pad" -lt 0 ]]; then pad=0; fi
    printf "%*s%b\n" "$pad" "" "$s"
}

center_line_width() {
    local s=$1
    local width_str=$2
    local width=$(get_visual_length "$width_str")
    local len=$(get_visual_length "$s")
    local pad=$(( (width - len) / 2 ))
    if [[ "$pad" -lt 0 ]]; then pad=0; fi
    printf "%*s%b\n" "$pad" "" "$s"
}

get_port_name() {
    local port=$1
    local remark=$(get_realm_remark "$port")
    if [[ -z "$remark" || "$remark" == "无" ]]; then
        echo "端口-$port"
    else
        echo "$remark-$port"
    fi
}

is_manual_blocked() {
    local port=$1
    # 1. zf 脚本自己手动关闭的端口
    [[ -f "$TRAFFIC_DIR/manual_block_${port}.conf" ]] && return 0
    # 2. quota.sh 按端口留的封禁标记
    [[ -f "$TRAFFIC_DIR/quota_manual_block_${port}.conf" ]] && return 0
    # 3. quota.sh 全机封禁标记
    [[ -f "$TRAFFIC_DIR/manual_block_all.conf" ]] && return 0
    return 1
}

ensure_monitor_timer() {
    cat > "$MONITOR_SERVICE" <<EOF
[Unit]
Description=Forwarding Traffic Monitor

[Service]
Type=oneshot
ExecStart=/bin/bash $SCRIPT_PATH monitor
EOF

    cat > "$MONITOR_TIMER" <<EOF
[Unit]
Description=Forwarding Traffic Monitor Timer

[Timer]
OnBootSec=10s
OnUnitActiveSec=10s
AccuracySec=1s
Unit=forwarding-traffic.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now forwarding-traffic.timer >/dev/null 2>&1
}

set_reset_timer() {
    local port=$1
    local name=$2
    local day=$3
    local svc="/etc/systemd/system/realm-reset-${port}.service"
    local timer="/etc/systemd/system/realm-reset-${port}.timer"

    systemctl disable --now "realm-reset-${port}.timer" >/dev/null 2>&1
    rm -f "$svc" "$timer"

    if [[ "$day" == "0" ]]; then
        systemctl daemon-reload
        return
    fi

    cat > "$svc" <<EOF
[Unit]
Description=Realm Reset Port ${port}

[Service]
Type=oneshot
ExecStart=/bin/bash $SCRIPT_PATH reset_port_exec $port "$name"
EOF

    cat > "$timer" <<EOF
[Unit]
Description=Realm Reset Port ${port} (monthly)

[Timer]
OnCalendar=*-*-$(printf "%02d" "$day") 00:00:00
Persistent=true
Unit=realm-reset-${port}.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now "realm-reset-${port}.timer" >/dev/null 2>&1
}

render_traffic_row() {
    local index=$1 port name rx tx total cycle_total rx_f tx_f total_f
    local had_traffic_lock=${TRAFFIC_LOCK_HELD:-0}
    local status_text="" is_stopped=false limit l_bytes rate v_len pad_len padding
    port="${r_lport[$index]}"
    name=$(get_port_name "$port")
    lock_linux_traffic || return 1
    read -r rx tx <<< "$(get_port_traffic "$port")"
    cycle_total=$((rx + tx))
    read -r rx tx <<< "$(get_port_total_traffic "$port" "$rx" "$tx")"
    if [[ "$had_traffic_lock" != 1 ]]; then unlock_linux_traffic || return 1; fi
    total=$((rx + tx))
    rx_f=$(format_bytes "$rx")
    tx_f=$(format_bytes "$tx")
    total_f=$(format_bytes "$total")
    if [[ -f "$TRAFFIC_DIR/limit_${port}.conf" ]]; then
        limit=$(cat "$TRAFFIC_DIR/limit_${port}.conf")
        l_bytes=$((limit * 1024 * 1024 * 1024))
        if (( cycle_total >= l_bytes )); then
            status_text="${RED}已停用${PLAIN}"
            is_stopped=true
        else
            status_text="${YELLOW}限${limit}G${PLAIN}"
        fi
    fi
    if [[ -f "$TRAFFIC_DIR/limit_rate_${port}.conf" && "$is_stopped" == "false" ]]; then
        rate=$(cat "$TRAFFIC_DIR/limit_rate_${port}.conf")
        if [[ -n "$status_text" ]]; then
            status_text="${status_text} ${YELLOW}限速${rate}M${PLAIN}"
        else
            status_text="${YELLOW}限速${rate}M${PLAIN}"
        fi
    fi
    # 与端口管理页使用相同的 nft 规则判断；标记文件尚未同步时也能显示关闭。
    if is_manual_blocked "$port" \
        || nft_has_rule realm_block input tcp dport "$port" drop \
        || nft_has_rule realm_block input udp dport "$port" drop; then
        if [[ "$is_stopped" == "true" ]]; then
            status_text="${WHITE}端口已关闭(已达限额)${PLAIN}"
        else
            status_text="${WHITE}端口已关闭${PLAIN}"
        fi
    elif [[ -z "$status_text" ]]; then
        status_text="${PLAIN}正常${PLAIN}"
    fi
    v_len=$(get_visual_length "$name")
    pad_len=$((30 - v_len - 7))
    padding=$(get_padding "$pad_len")
    printf "${GREEN}%d.${PLAIN}    %s%s ${PLAIN}出↑${PLAIN} %-12s    ${PLAIN}入↓${PLAIN} %-12s    ${PLAIN}总:${PLAIN} %-12s    %b" \
        "$((index+1))" "$name" "$padding" "$tx_f" "$rx_f" "$total_f" "$status_text"
}

# 只在内容变化时更新对应行；无变化时不向终端输出任何字符。
refresh_traffic_rows() {
    local count=$1 i up row changed=0
    for ((i=0; i<count; i++)); do
        row=$(render_traffic_row "$i")
        [[ "$row" == "${traffic_displayed_rows[$i]}" ]] && continue
        if (( changed == 0 )); then
            printf '\033[?25l\033[s'
            changed=1
        fi
        up=$((2 * count + 15 - 2 * i))
        printf '\033[u\033[%dA\r\033[2K%s' "$up" "$row"
        printf '\033[u'
        traffic_displayed_rows[$i]="$row"
    done
    (( changed == 0 )) || printf '\033[?25h'
}

show_traffic() {
    mkdir -p "$TRAFFIC_DIR"
    init_nftables
    local header_str="------------ 端口流量监控与限制 (Traffic Monitor) ------------"
    local sep_line="-------------------------------------------------------------------------------------------------------------"
    local count i c read_status row pending=""
    local -a traffic_displayed_rows=()
    center_line_width "${YELLOW}${header_str}${PLAIN}" "$sep_line"
    echo -e "$sep_line"
    get_realm_rules
    count=${#r_lport[@]}
    if (( count == 0 )); then
        echo -e "${YELLOW}暂无规则${PLAIN}"
    else
        for ((i=0; i<count; i++)); do
            row=$(render_traffic_row "$i")
            traffic_displayed_rows[$i]="$row"
            printf '%s\n' "$row"
            if (( i < count - 1 )); then printf '\n'; fi
        done
    fi
    echo -e "$sep_line"
    echo -e ""
    echo -e " ${GREEN}1.${PLAIN} 刷新统计"
    echo -e ""
    echo -e " ${GREEN}2.${PLAIN} 设置流量限制"
    echo -e ""
    echo -e " ${GREEN}3.${PLAIN} 设置端口限速"
    echo -e ""
    echo -e " ${GREEN}4.${PLAIN} 端口管理"
    echo -e ""
    echo -e " ${GREEN}5.${PLAIN} 重置流量统计数据"
    echo -e ""
    echo -e " ${GREEN}6.${PLAIN} 设置 Telegram 通知"
    echo -e ""
    echo -e " ${GREEN}0.${PLAIN} 返回上一页"
    echo -e ""
    if [[ -t 0 && -t 1 ]]; then
        printf '选项[0-6]: '
        while true; do
            IFS= read -r -t 5 c
            read_status=$?
            if (( read_status > 128 )); then
                pending+="$c"
                refresh_traffic_rows "$count"
                continue
            fi
            (( read_status != 0 )) && return
            c="$pending$c"
            break
        done
    else
        read -r -p "选项[0-6]: " c || return
    fi
    if [[ "$c" != "0" ]]; then printf '\n'; fi
    case "$c" in
        1) show_traffic ;;
        2) set_traffic_quota ;;
        3) set_port_limit ;;
        4) port_manager_menu ;;
        5) reset_traffic_menu ;;
        6) setup_tg_notify ;;
        0) return ;;
        *) show_traffic ;;
    esac
}

port_manager_menu() {
    echo -e "${YELLOW}------------ 端口管理 ------------${PLAIN}"
    echo -e ""
    get_realm_rules
    if [ ${#r_lport[@]} -eq 0 ]; then
        echo -e "${YELLOW}暂无规则${PLAIN}"
        echo -e ""
        read -n 1 -s -r -p "按任意键返回..."
        echo -e ""
        echo -e ""
        show_traffic
        return
    fi
    for ((i=0; i<${#r_lport[@]}; i++)); do
        name=$(get_port_name "${r_lport[$i]}")
        echo -e " ${GREEN}$((i+1)).${PLAIN} ${name}"
        echo -e ""
    done
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "选择[0-${#r_lport[@]}]: " idx
    echo -e ""
    if [[ "$idx" == "0" ]]; then show_traffic; return; fi
    if [[ ! "$idx" =~ ^[0-9]+$ ]] || [[ "$idx" -lt 1 ]] || [[ "$idx" -gt "${#r_lport[@]}" ]]; then
        port_manager_menu
        return
    fi
    real=$((idx-1))
    port_action_menu "${r_lport[$real]}"
}

port_action_menu() {
    local port=$1
    local status="${GREEN}running${PLAIN}"
    ensure_block_chain
    if nft_has_rule realm_block input tcp dport "$port" drop || nft_has_rule realm_block input udp dport "$port" drop; then
        status="${RED}stopped${PLAIN}"
    fi
    echo -e "${YELLOW}------------ 端口管理 ------------${PLAIN}"
    echo -e ""
    echo -e " 端口: ${port}  状态: ${status}"
    echo -e ""
    echo -e " ${GREEN}1.${PLAIN} 打开端口"
    echo -e ""
    echo -e " ${GREEN}2.${PLAIN} 关闭端口"
    echo -e ""
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "请选择[0-2]: " opt
    echo -e ""
    case "$opt" in
        1)
            # 如果被 quota.sh 全机封禁，不允许在 zf 里单独打开
            if [[ -f "$TRAFFIC_DIR/manual_block_all.conf" || -f "$TRAFFIC_DIR/quota_manual_block_${port}.conf" ]]; then
                echo -e "${RED}端口被 quota.sh 封禁中（流量超限或全机封禁），请先在 quota.sh 解除。${PLAIN}"
                echo -e ""
                read -n 1 -s -r -p "按任意键返回..."
                echo -e ""
                echo -e ""
                port_action_menu "$port"
                return
            fi
            rm -f "$TRAFFIC_DIR/manual_block_${port}.conf"
            nft_del_rule realm_block input tcp dport "$port" drop
            nft_del_rule realm_block input udp dport "$port" drop
            # 如果当前端口已达流量限制，不应强行开启，让 monitor 重新评估
            if [[ -f "$TRAFFIC_DIR/limit_${port}.conf" ]]; then
                local limit_gb total limit_bytes rx tx
                limit_gb=$(cat "$TRAFFIC_DIR/limit_${port}.conf")
                read rx tx <<< "$(get_port_traffic "$port")"
                total=$((rx + tx))
                limit_bytes=$((limit_gb * 1024 * 1024 * 1024))
                if [[ $total -ge $limit_bytes ]]; then
                    nft add rule inet realm_block input tcp dport "$port" drop
                    nft add rule inet realm_block input udp dport "$port" drop
                    echo -e "${YELLOW}端口流量已达上限，暂无法打开。${PLAIN}"
                    echo -e ""
                    read -n 1 -s -r -p "按任意键返回..."
                    echo -e ""
                    echo -e ""
                    port_action_menu "$port"
                    return
                fi
            fi
            echo -e "${GREEN}端口已开启！${PLAIN}"
            echo -e ""
            read -n 1 -s -r -p "按任意键返回..."
            echo -e ""
            echo -e ""
            port_action_menu "$port"
            ;;
        2)
            echo "1" > "$TRAFFIC_DIR/manual_block_${port}.conf"
            nft_has_rule realm_block input tcp dport "$port" drop || nft add rule inet realm_block input tcp dport "$port" drop
            nft_has_rule realm_block input udp dport "$port" drop || nft add rule inet realm_block input udp dport "$port" drop
            echo -e "${GREEN}端口已关闭！${PLAIN}"
            echo -e ""
            read -n 1 -s -r -p "按任意键返回..."
            echo -e ""
            echo -e ""
            port_action_menu "$port"
            ;;
        0) port_manager_menu ;;
        *) port_action_menu "$port" ;;
    esac
}

setup_tg_notify() {
    mkdir -p "$TRAFFIC_DIR"
    echo -e "${YELLOW}------------ 设置 Telegram 通知 ------------${PLAIN}"
    echo -e ""
    if [[ -f "$TG_CONF" ]]; then
        source "$TG_CONF"
        echo -e "当前 Token: ${GREEN}${TG_BOT_TOKEN:0:10}******${PLAIN}"
        echo -e "当前 ChatID: ${GREEN}${TG_CHAT_ID}${PLAIN}"
    else
        echo -e "当前状态: ${YELLOW}未配置${PLAIN}"
    fi
    echo -e ""
    echo -e " ${GREEN}1.${PLAIN} 配置/修改"
    echo -e ""
    echo -e " ${GREEN}2.${PLAIN} 测试消息"
    echo -e ""
    echo -e " ${GREEN}3.${PLAIN} 清除配置"
    echo -e ""
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "选项[0-3]: " o
    echo -e ""
    case "$o" in
        1) 
           read -p "Token: " t
           read -p "ChatID: " c
           echo "TG_BOT_TOKEN=\"$t\"" > "$TG_CONF"
           echo "TG_CHAT_ID=\"$c\"" >> "$TG_CONF"
           echo -e "${GREEN}保存成功${PLAIN}"
           echo -e ""
           read -n 1 -s -r -p "按键返回..."
           echo -e ""
           setup_tg_notify 
           ;;
        2) 
           echo -e "${YELLOW}发送中...${PLAIN}"
           send_tg_msg "转发脚本 通知测试"
           echo -e "${GREEN}发送完成${PLAIN}"
           echo -e ""
           read -n 1 -s -r -p "按键返回..."
           echo -e ""
           setup_tg_notify 
           ;;
        3) 
           rm -f "$TG_CONF"
           echo -e "${GREEN}已清除${PLAIN}"
           echo -e ""
           read -n 1 -s -r -p "按键返回..."
           echo -e ""
           setup_tg_notify 
           ;;
        0) show_traffic ;;
        *) setup_tg_notify ;;
    esac
}

set_traffic_quota() {
    mkdir -p "$TRAFFIC_DIR"
    echo -e "${YELLOW}------------ 设置流量限制 ------------${PLAIN}"
    get_realm_rules
    echo -e ""
    for ((i=0; i<${#r_lport[@]}; i++)); do
        name=$(get_port_name "${r_lport[$i]}")
        echo -e " ${GREEN}$((i+1)).${PLAIN} ${name}"
        echo -e ""
    done
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "选择[0-${#r_lport[@]}]: " idx
    echo -e ""
    if [[ "$idx" == "0" ]]; then show_traffic; return; fi
    if [[ ! "$idx" =~ ^[0-9]+$ ]] || [[ "$idx" -lt 1 ]] || [[ "$idx" -gt "${#r_lport[@]}" ]]; then
        set_traffic_quota
        return
    fi
    real=$((idx-1))
    port="${r_lport[$real]}"
    read -p "流量配额(GB, 0取消): " gb
    echo -e ""
    if [[ "$gb" == "0" ]]; then
        rm -f "$TRAFFIC_DIR/limit_${port}.conf"
        ensure_block_chain
        # 只有在"非手动封禁"时才清 drop 规则；否则保留 quota/zf 手动封禁
        if ! is_manual_blocked "$port"; then
            nft_del_rule realm_block input tcp dport "$port" drop
            nft_del_rule realm_block input udp dport "$port" drop
        fi
        echo -e "${YELLOW}已取消限制${PLAIN}"
    else
        if [[ ! "$gb" =~ ^[0-9]+$ ]]; then
            echo -e "${RED}请输入正整数！${PLAIN}"
            echo -e ""
            read -n 1 -s -r -p "按键返回..."
            set_traffic_quota
            return
        fi
        echo "$gb" > "$TRAFFIC_DIR/limit_${port}.conf"
        ensure_block_chain
        ensure_monitor_timer

        read rx tx <<< "$(get_port_traffic "$port")"
        total=$((rx + tx))
        limit_bytes=$((gb * 1024 * 1024 * 1024))
        if [[ $total -ge $limit_bytes ]]; then
            nft_has_rule realm_block input tcp dport "$port" drop || nft add rule inet realm_block input tcp dport "$port" drop
            nft_has_rule realm_block input udp dport "$port" drop || nft add rule inet realm_block input udp dport "$port" drop
        else
            # 没超限才清；但手动封禁不动
            if ! is_manual_blocked "$port"; then
                nft_del_rule realm_block input tcp dport "$port" drop
                nft_del_rule realm_block input udp dport "$port" drop
            fi
        fi

        echo -e "${GREEN}设置完成 (已启动后台自动监控)${PLAIN}"
    fi
    echo -e ""
    read -n 1 -s -r -p "按键返回..."
    echo -e ""
    echo -e ""
    show_traffic
}

set_port_limit() {
    mkdir -p "$TRAFFIC_DIR"
    echo -e "${YELLOW}------------ 设置端口限速 ------------${PLAIN}"
    get_realm_rules
    echo -e ""
    for ((i=0; i<${#r_lport[@]}; i++)); do
        name=$(get_port_name "${r_lport[$i]}")
        echo -e " ${GREEN}$((i+1)).${PLAIN} ${name}"
        echo -e ""
    done
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "选择[0-${#r_lport[@]}]: " idx
    echo -e ""
    if [[ "$idx" == "0" ]]; then show_traffic; return; fi
    real=$((idx-1))
    port="${r_lport[$real]}"
    dev=$(ip route|grep default|head -n1|awk '{print $5}')
    read -p "限速(Mbps, 0取消): " limit
    echo -e ""
    tc filter del dev $dev parent 1:0 protocol ip prio 1 u32 match ip sport $port 0xffff >/dev/null 2>&1
    tc class del dev $dev parent 1:1 classid 1:$(printf "%x" $port) >/dev/null 2>&1
    if [[ "$limit" == "0" ]]; then
        rm -f "$TRAFFIC_DIR/limit_rate_${port}.conf"
        echo -e "${YELLOW}已取消限速${PLAIN}"
    else
        if ! tc qdisc show dev $dev | grep -q "htb 1:"; then
             tc qdisc add dev $dev root handle 1: htb default 10
             tc class add dev $dev parent 1: classid 1:1 htb rate 1000mbit
        fi
        k=$((limit*1000))
        class_id="1:$(printf "%x" $port)"
        tc class add dev $dev parent 1:1 classid $class_id htb rate ${k}kbit ceil ${k}kbit
        tc filter add dev $dev protocol ip parent 1:0 prio 1 u32 match ip sport $port 0xffff flowid $class_id
        echo "$limit" > "$TRAFFIC_DIR/limit_rate_${port}.conf"
        echo -e "${GREEN}设置完成${PLAIN}"
    fi
    echo -e ""
    read -n 1 -s -r -p "按键返回..."
    echo -e ""
    echo -e ""
    show_traffic
}

reset_traffic_menu() {
    mkdir -p "$TRAFFIC_DIR"
    local header_str="------------ 重置流量统计 ------------"
    local header_len=$(get_visual_length "$header_str")
    echo -e "${YELLOW}${header_str}${PLAIN}"
    get_realm_rules
    echo -e ""
    for ((i=0; i<${#r_lport[@]}; i++)); do
        name=$(get_port_name "${r_lport[$i]}")
        port="${r_lport[$i]}"
        timer="realm-reset-${port}.timer"
        if systemctl list-timers --all | grep -q "$timer"; then
            day=$(systemctl cat "$timer" 2>/dev/null | grep "^OnCalendar=" | awk -F'-' '{print $3}' | awk '{print $1}' | sed 's/^0//')
            if [[ -n "$day" ]]; then
                st_text="每月${day}号重置"
            else
                st_text="已设置自动"
            fi
            st_color="${YELLOW}${st_text}${PLAIN}"
        else
            st_text="未设置自动"
            st_color="${PLAIN}${st_text}${PLAIN}"
        fi
        prefix_plain=" $((i+1)). ${name}"
        prefix_color=" ${GREEN}$((i+1)).${PLAIN} ${name}"
        status_plain="(${st_text})"
        status_color="(${st_color})"
        prefix_len=$(get_visual_length "$prefix_plain")
        status_len=$(get_visual_length "$status_plain")
        pad_len=$((header_len - prefix_len - status_len))
        if [[ $pad_len -lt 1 ]]; then pad_len=1; fi
        padding=$(get_padding "$pad_len")
        printf "%b%s%b\n" "$prefix_color" "$padding" "$status_color"
        echo -e ""
    done
    echo -e " ${GREEN}$(( ${#r_lport[@]} + 1 )).${PLAIN} 重置所有"
    echo -e ""
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "请选择[0-$(( ${#r_lport[@]} + 1 ))]: " idx 
    echo -e ""
    if [[ "$idx" == "0" ]]; then show_traffic; return; fi
    if [[ "$idx" == "$(( ${#r_lport[@]} + 1 ))" ]]; then
        lock_linux_traffic || return 1
        nft flush chain inet realm_stats input_counter
        nft flush chain inet realm_stats output_counter
        ensure_block_chain
        for port in "${r_lport[@]}"; do
            rm -f "$TRAFFIC_DIR/traffic_total_${port}.conf"
            # 如果该端口被手动/quota 封禁，保留封禁规则
            if is_manual_blocked "$port"; then
                continue
            fi
            nft_del_rule realm_block input tcp dport "$port" drop
            nft_del_rule realm_block input udp dport "$port" drop
        done
        # flush 之后重新给每个端口建 counter
        init_nftables
        unlock_linux_traffic || return 1
        echo -e "${GREEN}已重置所有${PLAIN}"
        echo -e "" 
        read -n 1 -s -r -p "按键返回..."
        echo -e ""
        echo -e ""
        reset_traffic_menu
        return
    fi
    real=$((idx-1))
    port="${r_lport[$real]}"
    name=$(get_port_name "$port")
    echo -e " ${GREEN}1.${PLAIN} 立即清零"
    echo -e ""
    echo -e " ${GREEN}2.${PLAIN} 设置自动重置日"
    echo -e ""
    echo -e " ${GREEN}0.${PLAIN} 返回"
    echo -e ""
    read -p "请选择[0-2]: " op 
    echo -e ""
    if [[ "$op" == "0" ]]; then reset_traffic_menu; return; fi
    if [[ "$op" == "1" ]]; then
        lock_linux_traffic || return 1
        rm -f "$TRAFFIC_DIR/traffic_total_${port}.conf"
        ensure_block_chain
        # 只有在非手动封禁时才解封
        if ! is_manual_blocked "$port"; then
            nft_del_rule realm_block input tcp dport "$port" drop
            nft_del_rule realm_block input udp dport "$port" drop
        fi
        nft_del_rule realm_stats input_counter  tcp dport "$port" counter
        nft_del_rule realm_stats output_counter tcp sport "$port" counter
        nft_del_rule realm_stats input_counter  udp dport "$port" counter
        nft_del_rule realm_stats output_counter udp sport "$port" counter
        nft add rule inet realm_stats input_counter  tcp dport "$port" counter
        nft add rule inet realm_stats output_counter tcp sport "$port" counter
        nft add rule inet realm_stats input_counter  udp dport "$port" counter
        nft add rule inet realm_stats output_counter udp sport "$port" counter
        unlock_linux_traffic || return 1
        echo -e "${GREEN}已清零${PLAIN}"
        echo -e "" 
        read -n 1 -s -r -p "按键返回..."
        echo -e ""
        echo -e ""
        reset_traffic_menu
    elif [[ "$op" == "2" ]]; then
        read -p "每月几号(1-31, 0关闭): " d
        echo -e ""
        set_reset_timer "$port" "$name" "$d"
        echo -e "${GREEN}设置成功${PLAIN}"
        echo -e "" 
        read -n 1 -s -r -p "按键返回..."
        echo -e ""
        echo -e ""
        reset_traffic_menu
    fi
}

uninstall_realm() {
    echo "" 
    read -p "确定要卸载 realm 吗？(y/n): " choice
    if [[ "$choice" == "y" ]]; then
        echo "" 
        systemctl stop realm
        systemctl disable realm
        rm -f $REALM_SERVICE
        rm -f $REALM_PATH
        rm -rf /etc/realm
        rm -f $REMARK_FILE
        systemctl daemon-reload
        echo ""
        echo -e "${GREEN}realm 已卸载${PLAIN}"
        echo ""
        read -p "按回车键继续..."
    fi
}

reset_realm_rules() {
    echo -e "\n${YELLOW}清空 realm 规则${PLAIN}\n"
    show_realm_list
    if [ $? -ne 0 ]; then
        echo ""
        read -p "按回车键继续..."
        return 
    fi

    read -p "确定要清空所有 realm 规则吗？(y/n): " choice
    
    if [[ "$choice" == "y" ]]; then
        # 停掉每端口的重置 timer + 清理各端口状态文件
        for port in "${r_lport[@]}"; do
            [[ -z "$port" ]] && continue
            systemctl disable --now "realm-reset-${port}.timer" >/dev/null 2>&1
            rm -f "/etc/systemd/system/realm-reset-${port}.service"
            rm -f "/etc/systemd/system/realm-reset-${port}.timer"
            rm -f "$TRAFFIC_DIR/limit_${port}.conf"
            rm -f "$TRAFFIC_DIR/limit_rate_${port}.conf"
            rm -f "$TRAFFIC_DIR/traffic_total_${port}.conf"
            rm -f "$TRAFFIC_DIR/manual_block_${port}.conf"
            # 注意：不动 quota.sh 的 quota_manual_block_${port}.conf 和 manual_block_all.conf
            # 清 nft 里该端口的 drop 和 counter 规则
            nft_del_rule realm_block    input           tcp dport "$port" drop
            nft_del_rule realm_block    input           udp dport "$port" drop
            nft_del_rule realm_stats    input_counter   tcp dport "$port" counter
            nft_del_rule realm_stats    output_counter  tcp sport "$port" counter
            nft_del_rule realm_stats    input_counter   udp dport "$port" counter
            nft_del_rule realm_stats    output_counter  udp sport "$port" counter
            # tc 限速也一并清理
            local dev
            dev=$(ip route | awk '/default/ {print $5; exit}')
            if [[ -n "$dev" ]]; then
                tc filter del dev "$dev" parent 1:0 protocol ip prio 1 u32 match ip sport "$port" 0xffff >/dev/null 2>&1
                tc class  del dev "$dev" parent 1:1 classid "1:$(printf "%x" "$port")" >/dev/null 2>&1
            fi
        done
        systemctl daemon-reload

        # 清空内存里的规则数组，再 rebuild → 关键修复
        r_lport=()
        r_ip=()
        r_port=()
        r_proto=()
        rebuild_realm_config
        : > "$REMARK_FILE"
        systemctl restart realm
        echo -e "\n${GREEN}realm 规则已清空${PLAIN}"
        echo "" 
        read -p "按回车键继续..."
    fi
}

verify_forwarding_runtime() {
    local probe_file=$1
    iptables --version >/dev/null 2>&1 && nft --version >/dev/null 2>&1 \
        && ip -Version >/dev/null 2>&1 && tc -V >/dev/null 2>&1 || {
        echo "iptables/nft/ip/tc 程序无法运行，请检查对应发行版的软件包和运行库。" >&2
        return 1
    }
    if ! iptables -w 5 -t nat -S >/dev/null 2>&1; then
        echo "当前 iptables 后端的 NAT 功能不可用，请检查内核模块和容器 NET_ADMIN 权限。" >&2
        return 1
    fi
    # --check 只验证，不向运行中的 ruleset 写入任何表、规则或计数器。
    cat > "$probe_file" <<EOF
add table inet forwarding_probe_$$
add chain inet forwarding_probe_$$ input { type filter hook input priority -300; }
add chain inet forwarding_probe_$$ output { type filter hook output priority 0; }
add rule inet forwarding_probe_$$ input tcp dport 12345 counter
add rule inet forwarding_probe_$$ input udp dport 12345 counter
add rule inet forwarding_probe_$$ output tcp sport 12345 counter
add rule inet forwarding_probe_$$ output udp sport 12345 counter
add rule inet forwarding_probe_$$ input tcp dport 12345 drop
add rule inet forwarding_probe_$$ input udp dport 12345 drop
delete table inet forwarding_probe_$$
EOF
    if ! nft --check --file "$probe_file"; then
        echo "当前内核或容器权限不支持所需的 nftables 统计/封禁功能。" >&2
        return 1
    fi
}

restore_iptables_backend() {
    local group=$1 previous=$2 current
    [[ -n "$previous" ]] || return 0
    current=$(update-alternatives --query "$group" 2>/dev/null | awk '/^Value: / {print $2; exit}')
    if [[ "$current" != "$previous" ]]; then
        update-alternatives --set "$group" "$previous" || return 1
    fi
}

firewall_rules_equal() {
    # 时间戳和自然增长的包/字节计数不属于规则变化。
    diff -q <(sed -E '/^#/d;s/\[[0-9]+:[0-9]+\]/[0:0]/g;s/ -c [0-9]+ [0-9]+//g' "$1") \
            <(sed -E '/^#/d;s/\[[0-9]+:[0-9]+\]/[0:0]/g;s/ -c [0-9]+ [0-9]+//g' "$2") >/dev/null
}

install_iptables_env() (
    require_install_systemd && detect_install_os && ensure_install_tools && lock_installation || return 1
    echo -e "${YELLOW}安装/更新 iptables ($INSTALL_OS $INSTALL_OS_VERSION)...${PLAIN}\n"
    local work_dir service group previous_v4="" previous_v6="" path index=0
    local packages_attempted=0 forwarding_attempted=0 service_enabled=0 was_enabled=0
    local old_ipv4 old_ipv6 restore_ok=1
    local -a saved_paths=()
    work_dir=$(mktemp -d /tmp/forwarding-firewall.XXXXXX) || return 1
    if [[ "$INSTALL_FAMILY" == apt ]]; then service=netfilter-persistent; else service=iptables; fi
    systemctl is-enabled --quiet "$service" && was_enabled=1
    old_ipv4=$(sysctl -n net.ipv4.ip_forward 2>/dev/null)
    old_ipv6=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null)
    for path in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/sysconfig/iptables /etc/sysconfig/ip6tables /etc/nftables.conf /etc/sysctl.d/ip_forward.conf; do
        if [[ -e "$path" ]]; then
            cp -p "$path" "$work_dir/persist.$index" || { rm -rf "$work_dir"; return 1; }
            saved_paths+=("$path")
            ((index+=1))
        fi
    done
    if command -v update-alternatives >/dev/null 2>&1; then
        previous_v4=$(update-alternatives --query iptables 2>/dev/null | awk '/^Value: / {print $2; exit}')
        previous_v6=$(update-alternatives --query ip6tables 2>/dev/null | awk '/^Value: / {print $2; exit}')
    fi
    for group in iptables ip6tables; do
        if command -v "${group}-save" >/dev/null 2>&1; then
            if ! "${group}-save" -c > "$work_dir/$group.before" 2> "$work_dir/$group.log"; then
                if [[ "$group" == ip6tables && -z "$old_ipv6" ]]; then
                    rm -f "$work_dir/$group.before"
                    echo "当前内核未提供 IPv6，跳过 IPv6 规则备份。"
                    continue
                fi
                # 无法快照已安装的规则时，不冒险更新其软件包。
                echo "无法备份 $group 现有规则，已停止安装。诊断文件: $work_dir" >&2
                return 1
            fi
        fi
    done
    restore_firewall_files_and_rules() {
        local restore_group restore_index=0 restore_path
        restore_ok=1
        restore_iptables_backend iptables "$previous_v4" || restore_ok=0
        restore_iptables_backend ip6tables "$previous_v6" || restore_ok=0
        for restore_path in "${saved_paths[@]}"; do
            cp -p "$work_dir/persist.$restore_index" "$restore_path" || restore_ok=0
            ((restore_index+=1))
        done
        for restore_group in iptables ip6tables; do
            [[ -f "$work_dir/$restore_group.before" ]] || continue
            if "${restore_group}-save" -c > "$work_dir/$restore_group.after" \
                && firewall_rules_equal "$work_dir/$restore_group.before" "$work_dir/$restore_group.after"; then
                continue
            fi
            # 只在软件包操作实际改变兼容表规则时恢复；不 flush nft 原生表及流量计数。
            "${restore_group}-restore" -w 5 -c < "$work_dir/$restore_group.before" || restore_ok=0
            if ! "${restore_group}-save" -c > "$work_dir/$restore_group.restored" \
                || ! firewall_rules_equal "$work_dir/$restore_group.before" "$work_dir/$restore_group.restored"; then
                restore_ok=0
            fi
        done
        (( restore_ok ))
    }
    firewall_install_cleanup() {
        local status=$?
        if (( status != 0 && packages_attempted )); then
            restore_firewall_files_and_rules || true
            if (( service_enabled && was_enabled == 0 )); then
                systemctl disable "$service" >/dev/null 2>&1 || restore_ok=0
            fi
            if (( forwarding_attempted )); then
                [[ ! "$old_ipv4" =~ ^[01]$ ]] || sysctl -w "net.ipv4.ip_forward=$old_ipv4" >/dev/null || restore_ok=0
                [[ ! "$old_ipv6" =~ ^[01]$ ]] || sysctl -w "net.ipv6.conf.all.forwarding=$old_ipv6" >/dev/null || restore_ok=0
                local original_sysctl=0 saved_path
                for saved_path in "${saved_paths[@]}"; do
                    [[ "$saved_path" != /etc/sysctl.d/ip_forward.conf ]] || original_sysctl=1
                done
                (( original_sysctl )) || rm -f /etc/sysctl.d/ip_forward.conf
            fi
            if (( restore_ok )); then
                echo "已保留/恢复原防火墙规则、后端和已有配置。" >&2
            else
                echo "防火墙状态未完全恢复，请使用备份检查。" >&2
            fi
            echo "软件包事务可能已部分执行；请检查包管理器输出，不会自动跨发行版降级系统依赖。" >&2
        fi
        if (( status == 0 )); then
            rm -rf "$work_dir"
        else
            echo "iptables 安装未完成，规则备份及诊断文件: $work_dir" >&2
        fi
        trap - EXIT
        exit "$status"
    }
    trap firewall_install_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    packages_attempted=1
    if [[ "$INSTALL_FAMILY" == apt ]]; then
        install_distribution_packages iptables iptables-persistent nftables iproute2 || return 1
    else
        install_distribution_packages iptables iptables-services nftables iproute || return 1
    fi
    restore_firewall_files_and_rules || return 1
    verify_forwarding_runtime "$work_dir/probe.nft" || return 1
    if [[ "$INSTALL_FAMILY" == apt ]]; then
        command -v netfilter-persistent >/dev/null 2>&1 || { echo "缺少 netfilter-persistent。" >&2; return 1; }
    fi
    systemctl daemon-reload && systemctl cat "$service" >/dev/null || return 1
    # 只设置开机持久化，不 start/restart 去重载现有规则和流量统计。
    service_enabled=1
    systemctl enable "$service" || return 1
    forwarding_attempted=1
    enable_forwarding || return 1
    echo -e "${GREEN}iptables 安装/更新完成，NAT 与 nftables 检查通过，已启用规则持久化。${PLAIN}"
    return 0
)

add_iptables_rule() {
    echo -e "\n${YELLOW}添加 iptables 转发规则${PLAIN}\n"
    
    read -p "请输入本地端口: " lport
    echo ""
    read -p "请输入目标 IP: " rip
    echo ""
    read -p "请输入目标端口: " rport
    echo ""
    read -p "请输入备注名称: " remarks
    echo ""
    
    echo "请选择转发协议:"
    echo ""
    echo "1. TCP + UDP"
    echo ""
    echo "2. 仅 TCP"
    echo ""
    echo "3. 仅 UDP"
    echo ""
    read -p "请输入选项 [1-3 回车默认1]: " proto_choice
    echo "" 
    
    if [[ -z "$proto_choice" ]]; then
        proto_choice="1"
    fi
    
    case "$proto_choice" in
        1) proto="both" ;;
        2) proto="tcp" ;;
        3) proto="udp" ;;
        *) proto="both" ;;
    esac

    # 用数组传参，避免 $comment_arg 在有空格的备注下被拆分 (修复)
    comment_args=()
    if [ -n "$remarks" ]; then
        comment_args=(-m comment --comment "$remarks")
    fi

    if [ "$proto" == "both" ]; then
        iptables -t nat -A PREROUTING -p tcp --dport "$lport" -j DNAT --to-destination "$rip:$rport" "${comment_args[@]}"
        iptables -t nat -A PREROUTING -p udp --dport "$lport" -j DNAT --to-destination "$rip:$rport" "${comment_args[@]}"
        iptables -t nat -A POSTROUTING -p tcp -d "$rip" --dport "$rport" -j MASQUERADE
        iptables -t nat -A POSTROUTING -p udp -d "$rip" --dport "$rport" -j MASQUERADE
    else
        iptables -t nat -A PREROUTING -p "$proto" --dport "$lport" -j DNAT --to-destination "$rip:$rport" "${comment_args[@]}"
        iptables -t nat -A POSTROUTING -p "$proto" -d "$rip" --dport "$rport" -j MASQUERADE
    fi

    if [ -f /etc/debian_version ]; then
        netfilter-persistent save
    else
        service iptables save
    fi
    
    echo ""
    echo -e "${GREEN}iptables 规则已添加并保存！${PLAIN}"
}

list_iptables_rules() {
    echo -e "\n${YELLOW}当前 iptables 转发规则：${PLAIN}"
    echo "" 
    iptables -t nat -L PREROUTING --line-numbers
    echo ""
    read -p "按回车键返回..."
}

del_iptables_rule() {
    while true; do
        echo -e "\n${YELLOW}删除 iptables 规则${PLAIN}"
        echo ""
        
        line_count=$(iptables -t nat -L PREROUTING --line-numbers | wc -l)
        rule_count=$((line_count - 2))
        
        if [ "$rule_count" -le 0 ]; then
             echo -e "${YELLOW}目前没有任何规则。${PLAIN}"
             echo ""
             read -p "按回车键继续..."
             return
        fi

        iptables -t nat -L PREROUTING --line-numbers
        echo ""

        echo "0. 返回上一级"
        echo ""
        
        read -p "请输入选项 [0-${rule_count}]: " num
        
        if [[ "$num" == "0" ]]; then
            return 
        fi
        
        echo ""

        if [[ ! "$num" =~ ^[0-9]+$ ]]; then
             echo -e "${RED}序号无效！${PLAIN}\n"
             read -p "按回车键重试..."
             continue
        fi

        iptables -t nat -D PREROUTING $num
        
        if [ -f /etc/debian_version ]; then
            netfilter-persistent save
        else
            service iptables save
        fi
        echo ""

        echo -e "${GREEN}规则序号 $num 已删除并保存！${PLAIN}\n"
        read -p "按回车键继续..."
    done
}

uninstall_iptables_rules() {
    echo -e "\n${YELLOW}清空 iptables 规则${PLAIN}\n"
    
    line_count=$(iptables -t nat -L PREROUTING --line-numbers | wc -l)
    rule_count=$((line_count - 2))
    if [ "$rule_count" -le 0 ]; then
         echo -e "${YELLOW}目前没有任何规则。${PLAIN}"
         echo ""
         read -p "按回车键继续..."
         return
    fi
    
    iptables -t nat -L PREROUTING --line-numbers
    echo ""

    read -p "确定要清空所有 iptables 规则并移除持久化配置吗？(y/n): " choice
    
    if [[ "$choice" == "y" ]]; then
        iptables -t nat -F
        
        echo ""
        if [ -f /etc/debian_version ]; then
            netfilter-persistent save
        else
            service iptables save
        fi
        echo ""

        echo -e "${GREEN}iptables 规则已清空。${PLAIN}"
        echo ""
        read -p "按回车键继续..."
    fi
}

uninstall_iptables_service() {
    echo ""
    read -p "确定要卸载 iptables 转发服务吗？(y/n): " choice
    if [[ "$choice" == "y" ]]; then
        echo ""
        iptables -t nat -F
        
        if [ -f /etc/debian_version ]; then
            netfilter-persistent save >/dev/null 2>&1
            systemctl stop netfilter-persistent
            systemctl disable netfilter-persistent
        else
            service iptables save >/dev/null 2>&1
            systemctl stop iptables
            systemctl disable iptables
        fi
        
        echo ""
        echo -e "${GREEN}iptables 已卸载${PLAIN}"
        echo ""
        read -p "按回车键继续..."
    fi
}

uninstall_all() {
    echo ""
    echo -e "${RED}警告：此操作将执行以下所有动作：${PLAIN}"
    echo ""
    echo "1. 卸载 realm (删除文件、配置、备注和服务)"
    echo ""
    echo "2. 清空 iptables 转发规则"
    echo ""
    echo "3. 清理端口流量监控配置"
    echo ""
    echo "4. 删除本脚本及 'zf' 快捷键"
    echo ""
    read -p "确定要彻底卸载脚本及所有组件吗？(y/n): " choice
    echo ""
    
    if [[ "$choice" == "y" ]]; then
        systemctl stop realm >/dev/null 2>&1
        systemctl disable realm >/dev/null 2>&1
        rm -f $REALM_SERVICE
        rm -f $REALM_PATH
        
        if [ -d "$TRAFFIC_DIR" ]; then
            dev=$(ip route|grep default|head -n1|awk '{print $5}')
            for file in "$TRAFFIC_DIR"/limit_rate_*.conf; do
                if [[ -f "$file" && -n "$dev" ]]; then
                    port=${file#*limit_rate_}
                    port=${port%.conf}
                    tc filter del dev $dev parent 1:0 protocol ip prio 1 u32 match ip sport $port 0xffff >/dev/null 2>&1
                    tc class del dev $dev parent 1:1 classid 1:$(printf "%x" $port) >/dev/null 2>&1
                fi
            done
            rm -f "$TRAFFIC_DIR"/limit_*.conf
            rm -f "$TRAFFIC_DIR"/limit_rate_*.conf
            rm -f "$TG_CONF"
        fi
        
        nft delete table inet realm_stats >/dev/null 2>&1
        nft delete table inet realm_block >/dev/null 2>&1
        
        if command -v crontab &> /dev/null; then
            crontab -l 2>/dev/null | grep -v "$SCRIPT_PATH reset_port_exec" | crontab -
        fi
        
        systemctl disable --now forwarding-traffic.timer >/dev/null 2>&1
        rm -f "$MONITOR_SERVICE"
        rm -f "$MONITOR_TIMER"
        systemctl daemon-reload
        
        rm -rf /etc/realm
        
        iptables -t nat -F
        
        if [ -f /etc/debian_version ]; then
            netfilter-persistent save
        else
            service iptables save
        fi
        
        rm -f /usr/bin/zf
        echo ""
        echo -e "${GREEN}卸载完成！脚本将自动退出。${PLAIN}"
        echo ""
        rm -f "$SCRIPT_PATH"
        exit 0
    fi
}

manage_realm_menu() {
    while true; do
        echo -e "\n${GREEN}===================================================${PLAIN}"
        echo ""
        echo -e "${YELLOW} ---- 管理 realm 规则 ----${PLAIN}"
        echo ""
        echo " 1. 查看 realm 规则"
        echo ""
        echo " 2. 删除 realm 规则"
        echo ""
        echo " 3. 清空所有 realm 规则"
        echo ""
        echo " 4. 卸载 realm"
        echo ""
        echo " 0. 返回主菜单"
        echo ""
        
        read -p "请输入选项 [0-4]: " sub_num

        case "$sub_num" in
            1) view_realm_rules ;;
            2) delete_realm_rule ;;
            3) reset_realm_rules ;;
            4) uninstall_realm ;;
            0) return ;;
            *) echo -e "\n${RED}请输入正确的数字！${PLAIN}\n"; read -p "按回车键继续..." ;;
        esac
    done
}

manage_iptables_menu() {
    while true; do
        echo -e "\n${GREEN}===================================================${PLAIN}"
        echo ""
        echo -e "${YELLOW} ---- 管理 iptables 规则 ----${PLAIN}"
        echo ""
        echo " 1. 查看 iptables 规则"
        echo ""
        echo " 2. 删除 iptables 规则"
        echo ""
        echo " 3. 清空所有 iptables 规则"
        echo ""
        echo " 4. 卸载 iptables"
        echo ""
        echo " 0. 返回主菜单"
        echo ""
        
        read -p "请输入选项 [0-4]: " sub_num

        case "$sub_num" in
            1) list_iptables_rules ;;
            2) del_iptables_rule ;;
            3) uninstall_iptables_rules ;;
            4) uninstall_iptables_service ;;
            0) return ;;
            *) echo -e "\n${RED}请输入正确的数字！${PLAIN}\n"; read -p "按回车键继续..." ;;
        esac
    done
}

manage_script_menu() {
    while true; do
        echo -e "\n${GREEN}===================================================${PLAIN}"
        echo ""
        echo -e "${YELLOW} ---- 脚本管理 ----${PLAIN}"
        echo ""
        echo " 1. 更新脚本"
        echo ""
        echo " 2. 卸载脚本"
        echo ""
        echo " 0. 返回"
        echo ""
        
        read -p "请输入选项 [0-2]: " sub_num

        case "$sub_num" in
            1) if update_script; then exit 0; fi ;;
            2) uninstall_all ;;
            0) return ;;
            *) echo -e "\n${RED}请输入正确的数字！${PLAIN}\n"; read -p "按回车键继续..." ;;
        esac
    done
}

show_menu() {
    check_status
    echo ""
    echo -e "${GREEN}========= 转发脚本 Script v1.7.7 By Shinyuz =========${PLAIN}"
    echo ""
    echo -e " realm: ${realm_status}"
    echo ""
    echo -e " iptables: ${iptables_status}"
    echo ""
    echo -e "${GREEN}===================================================${PLAIN}"
    echo ""
    
    echo -e "${YELLOW} ---- realm 管理 ------${PLAIN}"
    echo ""
    echo " 1. 添加 realm 转发规则"
    echo ""
    echo " 2. 修改 realm 规则"
    echo ""
    echo " 3. 管理 realm 规则"
    echo ""
    echo " 4. 安装/更新 realm"
    echo ""
    
    echo -e "${YELLOW} ---- iptables 管理 ----${PLAIN}"
    echo ""
    echo " 5. 添加 iptables 转发规则"
    echo ""
    echo " 6. 管理 iptables 规则"
    echo ""
    echo " 7. 安装/更新 iptables"
    echo ""
    
    echo "------------------------------"
    echo ""
    echo " 8. 端口流量使用情况"
    echo ""
    echo " 9. 脚本管理"
    echo ""
    echo " 0. 退出脚本"
    echo ""
    
    read -p "请输入选项 [0-9]: " num

    case "$num" in
        1) add_realm_rule; echo ""; read -p "按回车键继续..." ;;
        2) edit_realm_rule ;;
        3) manage_realm_menu ;;
        4) install_realm ;;
        5) add_iptables_rule; echo ""; read -p "按回车键继续..." ;;
        6) manage_iptables_menu ;;
        7) install_iptables_env ;; 
        8) echo ""; show_traffic ;;
        9) manage_script_menu ;;
        0) echo ""; exit 0 ;; 
        *) echo -e "\n${RED}请输入正确的数字！${PLAIN}\n"; read -p "按回车键继续..." ;;
    esac
}

if [[ "$1" == "reset_port_exec" ]]; then
    lock_linux_traffic || exit 1
    port="$2"
    # 先保存历史累计值，再清本周期计数；保存失败时保留原计数，避免丢失统计。
    if ! save_port_total_traffic "$port"; then
        echo "端口 ${port} 累计流量保存失败，已取消本次自动重置。" >&2
        exit 1
    fi
    ensure_block_chain
    # 如果该端口被手动(zf) 或 quota.sh 封禁，保留封禁规则
    if ! is_manual_blocked "$port"; then
        nft_del_rule realm_block input tcp dport "$port" drop
        nft_del_rule realm_block input udp dport "$port" drop
    fi
    nft_del_rule realm_stats input_counter  tcp dport "$port" counter
    nft_del_rule realm_stats output_counter tcp sport "$port" counter
    nft_del_rule realm_stats input_counter  udp dport "$port" counter
    nft_del_rule realm_stats output_counter udp sport "$port" counter
    nft add rule inet realm_stats input_counter  tcp dport "$port" counter
    nft add rule inet realm_stats output_counter tcp sport "$port" counter
    nft add rule inet realm_stats input_counter  udp dport "$port" counter
    nft add rule inet realm_stats output_counter udp sport "$port" counter
    name="$3"
    if [[ -z "$name" ]]; then
        name=$(get_port_name "$port")
    fi
    unlock_linux_traffic || exit 1
    send_tg_msg "🔔 [流量重置] 端口 ${name} (${port}) 已自动重置"
    exit 0
fi

if [[ "$1" == "monitor" ]]; then
    lock_linux_traffic || exit 1
    monitor_messages=()
    init_nftables
    ensure_block_chain
    # 只匹配 limit_<port>.conf，排除 limit_rate_*.conf (修复 glob 误匹配 bug)
    for file in "$TRAFFIC_DIR"/limit_*.conf; do
        [[ -f "$file" ]] || continue
        base=$(basename "$file")
        # 跳过 limit_rate_*.conf
        [[ "$base" == limit_rate_*.conf ]] && continue
        port=${base#limit_}
        port=${port%.conf}
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        limit_gb=$(cat "$file")
        [[ "$limit_gb" =~ ^[0-9]+$ ]] || continue
        read rx tx <<< "$(get_port_traffic "$port")"
        total=$((rx + tx))
        limit_bytes=$((limit_gb * 1024 * 1024 * 1024))
        if [[ $total -ge $limit_bytes ]]; then
            # 超限: 如果还没封，就封上
            if ! nft_has_rule realm_block input tcp dport "$port" drop && ! nft_has_rule realm_block input udp dport "$port" drop; then
                nft add rule inet realm_block input tcp dport "$port" drop
                nft add rule inet realm_block input udp dport "$port" drop
                name=$(get_port_name "$port")
                used_h=$(format_bytes $total)
                msg="🚨 [流量耗尽] 端口 ${name} (${port}) 已自动停止 (已用 ${used_h} / 限额 ${limit_gb}GB)"
                monitor_messages+=("$msg")
            fi
        else
            # 未超限: 如果被 zf 或 quota 手动封禁，保留
            if is_manual_blocked "$port"; then
                continue
            fi
            nft_del_rule realm_block input tcp dport "$port" drop
            nft_del_rule realm_block input udp dport "$port" drop
        fi
    done
    unlock_linux_traffic || exit 1
    for msg in "${monitor_messages[@]}"; do send_tg_msg "$msg"; done
    exit 0
fi

check_root
set_shortcut

if ! realm_binary_usable "$REALM_PATH" >/dev/null 2>&1; then
    install_realm || echo -e "${RED}realm 尚未安装，可在菜单中重试。${PLAIN}"
fi

if ! iptables --version >/dev/null 2>&1 \
    || ! nft --version >/dev/null 2>&1 \
    || ! ip -Version >/dev/null 2>&1 \
    || ! tc -V >/dev/null 2>&1 \
    || { [ -f /etc/debian_version ] && ! command -v netfilter-persistent >/dev/null 2>&1; }; then
    install_iptables_env || echo -e "${RED}iptables 尚未正确安装，可在菜单中重试。${PLAIN}"
fi

if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
    init_nftables
fi
while true; do
    show_menu
done
