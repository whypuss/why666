#!/bin/bash
# WhyNet Dual-Plane TLS 1.3 + QUIC/UDP Hybrid Accelerated Protocol management for why666

whynet_ensure_bin() {
    mkdir -m 700 -p "$is_whynet_dir"
    mkdir -p "$is_core_dir/bin" "$is_log_dir"
    if [[ ! -x $is_whynet_bin ]]; then
        msg "$(_yellow "未检测到 whynet 核心, 正在获取最新版 whynet-linux-${is_arch}...")"
        load download.sh
        local _prev_dont_exit=$is_dont_auto_exit
        is_dont_auto_exit=1
        if download whynet 2>/dev/null && [[ -x $is_whynet_bin ]]; then
            is_dont_auto_exit=$_prev_dont_exit
        else
            is_dont_auto_exit=$_prev_dont_exit
            # Fallback: build from bundled Go source when running from local repo / pre-release
            local _src_dir=""
            if [[ -f "$is_sh_dir/whynet/go.mod" ]]; then
                _src_dir="$is_sh_dir/whynet"
            elif [[ -f "$PWD/whynet/go.mod" ]]; then
                _src_dir="$PWD/whynet"
            fi
            if [[ $_src_dir && $(type -P go) ]]; then
                msg "$(_yellow "未找到已发布的预编译包, 检测到 Go 环境, 正在本地源码编译 whynet...")"
                if (cd "$_src_dir" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${is_sh_ver}" -o "$is_whynet_bin" ./cmd/whynet); then
                    chmod +x "$is_whynet_bin"
                else
                    err "本地源码编译 whynet 失败."
                fi
            else
                err "下载 whynet-linux-${is_arch} 失败, 且本地无 Go 编译环境. 请确认仓库已发布含 whynet 资产的 Release (https://github.com/${is_whynet_repo}/releases)."
            fi
        fi
        is_whynet_installed=1
        is_whynet_ver=$("$is_whynet_bin" version 2>/dev/null | awk '{print $2}' | head -n1)
        msg "$(_green "whynet 核心就绪 ($is_whynet_ver)")"
    fi
}

whynet_validate_mode() {
    case ${1,,} in
    "" | hybrid | race | udp | tls) return 0 ;;
    *) return 1 ;;
    esac
}

whynet_cert_pin() {
    if [[ -f $is_whynet_cert ]]; then
        openssl x509 -noout -fingerprint -sha256 -in "$is_whynet_cert" 2>/dev/null | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]'
    fi
}

whynet_build_info() {
    whynet_url=""
    whynet_client_cmd=""
    whynet_cur_port=""
    whynet_cur_mode=""
    whynet_cur_sni=""
    whynet_cur_token=""
    whynet_cur_pin=""
    whynet_cur_up=""
    whynet_cur_down=""
    whynet_cur_addr=""
    [[ ! -f $is_whynet_conf ]] && return 1

    get_ip
    local listen_val
    listen_val=$(jq -r '.listen // ":8443"' "$is_whynet_conf")
    whynet_cur_port=${listen_val##*:}
    whynet_cur_mode=$(jq -r '.mode // "hybrid"' "$is_whynet_conf")
    whynet_cur_sni=$(jq -r '.sni // "www.cloudflare.com"' "$is_whynet_conf")
    whynet_cur_token=$(jq -r '.token // empty' "$is_whynet_conf")
    whynet_cur_up=$(jq -r '.up_mbps // 0' "$is_whynet_conf")
    whynet_cur_down=$(jq -r '.down_mbps // 0' "$is_whynet_conf")
    whynet_cur_pin=$(whynet_cert_pin)

    local host_ip=$ip
    local fmt_host=$host_ip
    [[ $host_ip == *:* ]] && fmt_host="[$host_ip]"
    whynet_cur_addr=$host_ip

    local enc_tok enc_sni
    enc_tok=$(jq -rn --arg v "$whynet_cur_token" '$v|@uri')
    enc_sni=$(jq -rn --arg v "$whynet_cur_sni" '$v|@uri')

    local q="mode=${whynet_cur_mode}&sni=${enc_sni}&insecure=1"
    [[ $whynet_cur_pin ]] && q+="&pinSHA256=${whynet_cur_pin}"
    [[ $whynet_cur_up && $whynet_cur_up != "0" ]] && q+="&up=${whynet_cur_up}"
    [[ $whynet_cur_down && $whynet_cur_down != "0" ]] && q+="&down=${whynet_cur_down}"

    whynet_url="whynet://${enc_tok}@${fmt_host}:${whynet_cur_port}?${q}#why666-whynet-${host_ip}"
    whynet_client_cmd="whynet client --url '${whynet_url}' --socks 127.0.0.1:1080 --http 127.0.0.1:1081"
    return 0
}

whynet_setup() {
    local want_port=${1:-auto}
    local want_mode=${2:-hybrid}
    local want_sni=${3:-$is_random_servername}
    local want_token=${4:-}
    local want_up=${5:-0}
    local want_down=${6:-0}

    want_mode=${want_mode,,}
    [[ ! $want_mode || $want_mode == "auto" ]] && want_mode="hybrid"
    whynet_validate_mode "$want_mode" || err "不支持的 WhyNet 模式: $want_mode (仅支持 hybrid / race / udp / tls)"

    if [[ ! $want_port || $want_port == "auto" ]]; then
        get_port
        want_port=$tmp_port
    else
        [[ ! $want_port =~ ^[0-9]+$ || $want_port -lt 1 || $want_port -gt 65535 ]] && err "无效端口: $want_port (范围 1-65535)"
    fi

    [[ ! $want_sni || $want_sni == "auto" ]] && want_sni=$is_random_servername
    [[ ! $want_up =~ ^[0-9]+$ ]] && want_up=0
    [[ ! $want_down =~ ^[0-9]+$ ]] && want_down=0

    whynet_ensure_bin

    mkdir -m 700 -p "$is_whynet_dir"
    chmod 700 "$is_whynet_dir"

    local kg_json
    kg_json=$("$is_whynet_bin" keygen --sni "$want_sni" --cert "$is_whynet_cert" --key "$is_whynet_key" --json) \
        || err "生成 WhyNet 证书与密钥失败."
    chmod 600 "$is_whynet_cert" "$is_whynet_key"

    if [[ ! $want_token || $want_token == "auto" ]]; then
        want_token=$(jq -r '.token' <<<"$kg_json")
    fi

    (
        umask 077
        jq -n \
            --arg listen ":${want_port}" \
            --arg token "$want_token" \
            --arg cert "$is_whynet_cert" \
            --arg key "$is_whynet_key" \
            --arg sni "$want_sni" \
            --arg mode "$want_mode" \
            --argjson up "$want_up" \
            --argjson down "$want_down" \
            '{
                listen: $listen,
                token: $token,
                cert: $cert,
                key: $key,
                sni: $sni,
                mode: $mode,
                up_mbps: $up,
                down_mbps: $down,
                enable_tls: true,
                enable_udp: true,
                log_level: "info"
            }' >"$is_whynet_conf"
    )
    chmod 600 "$is_whynet_conf"

    load systemd.sh
    install_service whynet &>/dev/null
    manage restart whynet &>/dev/null
    sleep 1

    if [[ ! $is_quiet && ! $is_dont_show_info ]]; then
        whynet_info
    fi
    return 0
}

whynet_info() {
    if [[ ! -f $is_whynet_conf ]]; then
        err "尚未配置 WhyNet 协议, 请运行: $is_app whynet add [port|auto] [hybrid|race|udp|tls]"
    fi
    whynet_build_info

    local st
    if _is_svc_running "$is_whynet_service_name" "$is_whynet_bin"; then
        st=$(_green "running")
    else
        st=$(_red_bg "stopped")
    fi

    msg "\n-------------- WhyNet (TLS 1.3 + QUIC/UDP 混合加速) -------------"
    msg "状态 (status)\t\t= $st"
    msg "协议 (protocol)\t\t= \e[45mwhynet (TLS 1.3 TCP + QUIC UDP 同端口双通道)\e[0m"
    msg "地址 (address)\t\t= \e[45m${whynet_cur_addr}\e[0m"
    msg "端口 (port TCP+UDP)\t= \e[45m${whynet_cur_port}\e[0m"
    msg "加速模式 (mode)\t\t= \e[45m${whynet_cur_mode}\e[0m"
    msg "认证密钥 (token)\t= \e[45m${whynet_cur_token}\e[0m"
    msg "伪装 SNI (sni)\t\t= \e[45m${whynet_cur_sni}\e[0m"
    [[ $whynet_cur_pin ]] && msg "证书指纹 (pinSHA256)\t= \e[45m${whynet_cur_pin}\e[0m"
    msg "------------- WhyNet 分享链接 (URI) -------------"
    msg "\e[4;45m${whynet_url}\e[0m"
    msg "------------- 客户端一键连接命令 -------------"
    msg "\e[36m${whynet_client_cmd}\e[0m"
    msg "------------- END -------------\n"
}

whynet_client_json() {
    if [[ ! -f $is_whynet_conf ]]; then
        err "尚未配置 WhyNet 协议."
    fi
    whynet_build_info
    local fmt_host=$whynet_cur_addr
    [[ $fmt_host == *:* ]] && fmt_host="[$fmt_host]"
    jq -n \
        --arg server "${fmt_host}:${whynet_cur_port}" \
        --arg token "$whynet_cur_token" \
        --arg sni "$whynet_cur_sni" \
        --arg mode "$whynet_cur_mode" \
        --arg pin "$whynet_cur_pin" \
        --argjson up "${whynet_cur_up:-0}" \
        --argjson down "${whynet_cur_down:-0}" \
        '{
            server: $server,
            token: $token,
            sni: $sni,
            mode: $mode,
            insecure: true,
            pin_sha256: $pin,
            up_mbps: $up,
            down_mbps: $down,
            socks5: "127.0.0.1:1080",
            http: "127.0.0.1:1081"
        }'
}

whynet_switch_mode() {
    [[ ! -f $is_whynet_conf ]] && err "尚未配置 WhyNet 协议."
    local cur new_m=$1
    cur=$(jq -r '.mode // "hybrid"' "$is_whynet_conf")
    if [[ ! $new_m ]]; then
        is_tmp_list=("hybrid (TLS+UDP 智能混合加速, 默认推荐)" "race (双通道冗余竞速, 极致低延迟)" "udp (QUIC/UDP 优先 + TLS 自动回落)" "tls (纯 TLS 1.3 模式)")
        ask list _wn_m null "\n请选择 WhyNet 加速模式:\n"
        case $REPLY in
        1) new_m="hybrid" ;;
        2) new_m="race" ;;
        3) new_m="udp" ;;
        4) new_m="tls" ;;
        esac
    fi
    new_m=${new_m,,}
    whynet_validate_mode "$new_m" || err "不支持的模式: $new_m (仅支持 hybrid / race / udp / tls)"

    (umask 077 && jq --arg m "$new_m" '.mode = $m' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    chmod 600 "$is_whynet_conf"
    manage restart whynet &>/dev/null
    sleep 1
    msg "\n已切换 WhyNet 加速模式: $(_green "$cur -> $new_m")\n"
    [[ ! $is_quiet ]] && whynet_info
}

whynet_change_port() {
    [[ ! -f $is_whynet_conf ]] && err "尚未配置 WhyNet 协议."
    local new_p=$1
    if [[ ! $new_p || $new_p == "auto" ]]; then
        get_port
        new_p=$tmp_port
    fi
    [[ ! $new_p =~ ^[0-9]+$ || $new_p -lt 1 || $new_p -gt 65535 ]] && err "无效端口: $new_p (范围 1-65535)"
    (umask 077 && jq --arg l ":${new_p}" '.listen = $l' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    chmod 600 "$is_whynet_conf"
    manage restart whynet &>/dev/null
    sleep 1
    msg "\n已更新 WhyNet 同端口 (TCP+UDP): $(_green "$new_p")\n"
    [[ ! $is_quiet ]] && whynet_info
}

whynet_del() {
    manage stop whynet &>/dev/null
    manage disable whynet &>/dev/null
    if [[ $is_systemd ]]; then
        rm -f "/lib/systemd/system/${is_whynet_service_name}.service"
        systemctl daemon-reload &>/dev/null
    elif [[ $is_openrc ]]; then
        rm -f "/etc/init.d/${is_whynet_service_name}"
    fi
    rm -rf "$is_whynet_dir" "$is_whynet_log"
    msg "\n$(_green "已关闭并移除 WhyNet 协议配置与服务.")\n"
}

whynet_menu() {
    msg "\n------------- WhyNet 混合加速协议管理 (TLS 1.3 + QUIC/UDP) -------------"
    local menu_opts=(
        "一键安装/重置 WhyNet (默认 hybrid 混合加速, 自动端口)"
        "查看 WhyNet 节点信息与分享链接"
        "导出客户端配置文件 (client.json)"
        "切换加速模式 (hybrid / race / udp / tls)"
        "更换端口 (随机或指定)"
        "运行本地回环压测 (whynet bench)"
        "重启 WhyNet 服务"
        "更新 WhyNet 内核"
        "关闭并删除 WhyNet"
    )
    is_tmp_list=("${menu_opts[@]}")
    ask list is_whynet_pick null ""
    case $REPLY in
    1) whynet_setup auto hybrid ;;
    2) whynet_info ;;
    3) whynet_client_json ;;
    4) whynet_switch_mode ;;
    5)
        ask string _wp "请输入新端口 (直接回车随机分配): "
        whynet_change_port "${_wp:-auto}"
        ;;
    6)
        whynet_ensure_bin
        "$is_whynet_bin" bench --mb 4
        ;;
    7)
        manage restart whynet &>/dev/null
        sleep 1
        whynet_info
        ;;
    8) update whynet ;;
    9) whynet_del ;;
    esac
}

whynet_main() {
    case ${1,,} in
    "" | menu)
        whynet_menu
        ;;
    a | add | install | init | setup)
        whynet_setup "${2:-auto}" "${3:-hybrid}" "${4:-}" "${5:-}" "${6:-0}" "${7:-0}"
        ;;
    i | info)
        whynet_info
        ;;
    url)
        whynet_build_info || err "尚未配置 WhyNet 协议."
        msg "$whynet_url"
        ;;
    qr)
        whynet_build_info || err "尚未配置 WhyNet 协议."
        if [[ $(type -P qrencode) ]]; then
            qrencode -t ANSIUTF8 "${whynet_url}" 2>/dev/null || qrencode -t ANSI "${whynet_url}"
        else
            msg "请安装 qrencode: $(_green "$cmd install -y qrencode")"
        fi
        msg "\n${whynet_url}\n"
        ;;
    client | client-json)
        whynet_client_json
        ;;
    mode | switch)
        whynet_switch_mode "$2"
        ;;
    port)
        whynet_change_port "${2:-auto}"
        ;;
    bench)
        whynet_ensure_bin
        "$is_whynet_bin" bench "${@:2}"
        ;;
    s | status)
        if _is_svc_running "$is_whynet_service_name" "$is_whynet_bin"; then
            msg "\nWhyNet (${is_whynet_ver}): $(_green running)\n"
        else
            msg "\nWhyNet: $(_red_bg stopped)\n"
        fi
        ;;
    start | stop | restart)
        manage "$1" whynet &
        msg "\nWhyNet 执行: $(_green "$1")\n"
        ;;
    log)
        if [[ -f $is_whynet_log ]]; then
            tail -n 50 "$is_whynet_log"
        else
            err "未找到 WhyNet 日志文件 ($is_whynet_log)."
        fi
        ;;
    u | update)
        update whynet "$2"
        ;;
    d | del | rm | remove)
        whynet_del
        ;;
    *)
        err "无法识别 whynet 子命令 ($1), 用法: $is_app whynet [add|info|url|qr|client|mode|port|bench|status|restart|log|update|del]"
        ;;
    esac
}
