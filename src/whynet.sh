#!/bin/bash
# WhyNet Dual-Plane TLS 1.3 + QUIC/UDP Hybrid Accelerated Protocol management for why666

whynet_ensure_bin() {
    mkdir -m 700 -p "$is_whynet_dir"
    mkdir -p "$is_core_dir/bin" "$is_log_dir"

    local cur_bin_ver=""
    if [[ -x $is_whynet_bin ]]; then
        cur_bin_ver=$("$is_whynet_bin" version 2>/dev/null | awk '{print $2}' | head -n1)
    fi

    # Build from local source tree first when running --local-install with Go toolchain (CI / dev)
    local _src_dir=""
    if [[ -f "$is_sh_dir/whynet/go.mod" ]]; then
        _src_dir="$is_sh_dir/whynet"
    elif [[ -f "$PWD/whynet/go.mod" ]]; then
        _src_dir="$PWD/whynet"
    fi

    if [[ $_src_dir && $(type -P go) && $cur_bin_ver != "$is_sh_ver" ]]; then
        msg "$(_yellow "检测到本地 Go 源码环境, 正在编译 whynet (${is_sh_ver})...")"
        if (cd "$_src_dir" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${is_sh_ver}" -o "$is_whynet_bin" ./cmd/whynet); then
            chmod +x "$is_whynet_bin"
            is_whynet_installed=1
            is_whynet_ver=$("$is_whynet_bin" version 2>/dev/null | awk '{print $2}' | head -n1)
            msg "$(_green "whynet 核心就绪 ($is_whynet_ver)")"
            return 0
        fi
    fi

    # Auto-install or auto-upgrade prebuilt binary when missing or older than script version
    if [[ ! -x $is_whynet_bin || ( $is_sh_ver && $cur_bin_ver && $cur_bin_ver != "$is_sh_ver" ) ]]; then
        msg "$(_yellow "正在获取最新版 whynet-linux-${is_arch} (${cur_bin_ver:-未安装} -> ${is_sh_ver})...")"
        load download.sh
        local _prev_dont_exit=$is_dont_auto_exit
        is_dont_auto_exit=1
        if download whynet 2>/dev/null && [[ -x $is_whynet_bin ]]; then
            is_dont_auto_exit=$_prev_dont_exit
        elif [[ -x $is_whynet_bin ]]; then
            # Keep existing working binary if GitHub release for new tag is still publishing
            is_dont_auto_exit=$_prev_dont_exit
        else
            is_dont_auto_exit=$_prev_dont_exit
            err "下载 whynet-linux-${is_arch} 失败. 请检查网络连接或确认 Release 已发布 (https://github.com/${is_whynet_repo}/releases)."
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

whynet_open_firewall() {
    local p=$1
    [[ ! $p =~ ^[0-9]+$ ]] && return 0
    if type -P ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${p}/tcp" &>/dev/null || true
        ufw allow "${p}/udp" &>/dev/null || true
    fi
    if type -P firewall-cmd &>/dev/null && firewall-cmd --state &>/dev/null; then
        firewall-cmd --permanent --add-port="${p}/tcp" &>/dev/null || true
        firewall-cmd --permanent --add-port="${p}/udp" &>/dev/null || true
        firewall-cmd --reload &>/dev/null || true
    fi
}

whynet_stop_existing() {
    load systemd.sh
    manage stop whynet &>/dev/null || true
    if type -P pkill &>/dev/null; then
        pkill -x "$(basename "$is_whynet_bin")" 2>/dev/null || true
    elif type -P killall &>/dev/null; then
        killall "$(basename "$is_whynet_bin")" 2>/dev/null || true
    fi
    sleep 0.3 2>/dev/null || sleep 1
}

whynet_assert_port_free() {
    local check_p=$1
    # 1. Check sing-box managed inbound configs
    if [[ -d $is_conf_dir ]]; then
        local f fp
        for f in "$is_conf_dir"/*.json; do
            [[ -f $f ]] || continue
            fp=$(jq -r '.inbounds[0].listen_port // empty' "$f" 2>/dev/null)
            if [[ $fp == "$check_p" ]]; then
                err "端口 ${check_p} 已被现有 sing-box 节点 ($(basename "$f")) 占用!\n请先删除该节点: $(_green "$is_app del $(basename "$f")") , 或改用其他空闲端口."
            fi
        done
    fi
    # 2. Check live OS sockets (after stopping existing whynet)
    local hit=""
    if type -P ss &>/dev/null; then
        hit=$(ss -tulnp 2>/dev/null | grep -E ":${check_p}([[:space:]]|$)" || true)
    elif type -P netstat &>/dev/null; then
        hit=$(netstat -tulnp 2>/dev/null | grep -E ":${check_p}([[:space:]]|$)" || true)
    fi
    if [[ $hit ]]; then
        err "端口 ${check_p} 当前已被系统其他进程占用, WhyNet 无法绑定:\n${hit}\n请释放该端口或改用其他空闲端口."
    fi
}

whynet_start_and_verify() {
    mkdir -p "$is_log_dir"
    touch "$is_whynet_log"
    chmod 600 "$is_whynet_log" 2>/dev/null || true

    load systemd.sh
    install_service whynet &>/dev/null || true
    manage restart whynet &>/dev/null || true
    sleep 1

    # Container / OpenRC fallback: if service supervisor didn't start whynet, launch directly in background.
    if ! _is_svc_running "$is_whynet_service_name" "$is_whynet_bin"; then
        nohup "$is_whynet_bin" server -c "$is_whynet_conf" >>"$is_whynet_log" 2>&1 </dev/null &
        sleep 1
    fi

    if ! _is_svc_running "$is_whynet_service_name" "$is_whynet_bin"; then
        local recent_log=""
        [[ -f $is_whynet_log ]] && recent_log=$(tail -n 20 "$is_whynet_log" 2>/dev/null)
        err "WhyNet 服务启动失败! 最近日志 (${is_whynet_log}):\n${recent_log:-无日志输出}"
    fi

    whynet_selfcheck_msg=""
    if [[ ! ${WHYNET_SKIP_SELFCHECK:-} ]] && "$is_whynet_bin" --help 2>&1 | grep -q 'whynet check'; then
        local chk_out
        if chk_out=$("$is_whynet_bin" check -c "$is_whynet_conf" 2>&1); then
            whynet_selfcheck_msg="$chk_out"
        else
            local recent_log=""
            [[ -f $is_whynet_log ]] && recent_log=$(tail -n 20 "$is_whynet_log" 2>/dev/null)
            err "WhyNet 进程已启动但本地握手自检失败: ${chk_out}\n日志:\n${recent_log}"
        fi
    fi
}

whynet_build_info() {
    whynet_url=""
    whynet_client_cmd=""
    whynet_cur_port=""
    whynet_cur_udp_port=""
    whynet_cur_ext_port=""
    whynet_cur_ext_udp_port=""
    whynet_cur_ext_host=""
    whynet_cur_share_port=""
    whynet_cur_share_udp_port=""
    whynet_cur_mode=""
    whynet_cur_sni=""
    whynet_cur_token=""
    whynet_cur_pin=""
    whynet_cur_up=""
    whynet_cur_down=""
    whynet_cur_addr=""
    [[ ! -f $is_whynet_conf ]] && return 1

    get_ip
    local listen_val udp_listen_val
    listen_val=$(jq -r '.listen // ":8443"' "$is_whynet_conf")
    whynet_cur_port=${listen_val##*:}
    udp_listen_val=$(jq -r '.udp_listen // empty' "$is_whynet_conf")
    if [[ $udp_listen_val ]]; then
        whynet_cur_udp_port=${udp_listen_val##*:}
    else
        whynet_cur_udp_port=$whynet_cur_port
    fi
    whynet_cur_ext_port=$(jq -r '.ext_port // 0' "$is_whynet_conf")
    if [[ $whynet_cur_ext_port =~ ^[0-9]+$ && $whynet_cur_ext_port -gt 0 ]]; then
        whynet_cur_share_port=$whynet_cur_ext_port
    else
        whynet_cur_ext_port=0
        whynet_cur_share_port=$whynet_cur_port
    fi
    whynet_cur_ext_udp_port=$(jq -r '.ext_udp_port // 0' "$is_whynet_conf")
    if [[ $whynet_cur_ext_udp_port =~ ^[0-9]+$ && $whynet_cur_ext_udp_port -gt 0 ]]; then
        whynet_cur_share_udp_port=$whynet_cur_ext_udp_port
    elif [[ $udp_listen_val ]]; then
        whynet_cur_ext_udp_port=0
        whynet_cur_share_udp_port=$whynet_cur_udp_port
    else
        whynet_cur_ext_udp_port=0
        whynet_cur_share_udp_port=$whynet_cur_share_port
    fi
    whynet_cur_mode=$(jq -r '.mode // "hybrid"' "$is_whynet_conf")
    whynet_cur_sni=$(jq -r '.sni // empty' "$is_whynet_conf")
    whynet_cur_token=$(jq -r '.token // empty' "$is_whynet_conf")
    whynet_cur_up=$(jq -r '.up_mbps // 0' "$is_whynet_conf")
    whynet_cur_down=$(jq -r '.down_mbps // 0' "$is_whynet_conf")
    whynet_cur_ext_host=$(jq -r '.ext_host // empty' "$is_whynet_conf")
    whynet_cur_pin=$(whynet_cert_pin)

    local host_ip=$ip
    [[ $whynet_cur_ext_host ]] && host_ip=$whynet_cur_ext_host
    local fmt_host=$host_ip
    [[ $host_ip == *:* ]] && fmt_host="[$host_ip]"
    whynet_cur_addr=$host_ip

    local enc_tok enc_sni
    enc_tok=$(jq -rn --arg v "$whynet_cur_token" '$v|@uri')

    local q="mode=${whynet_cur_mode}&insecure=1"
    if [[ $whynet_cur_sni ]]; then
        enc_sni=$(jq -rn --arg v "$whynet_cur_sni" '$v|@uri')
        q+="&sni=${enc_sni}"
    fi
    [[ $whynet_cur_share_udp_port && $whynet_cur_share_udp_port != "$whynet_cur_share_port" ]] && q+="&udpPort=${whynet_cur_share_udp_port}"
    [[ $whynet_cur_pin ]] && q+="&pinSHA256=${whynet_cur_pin}"
    [[ $whynet_cur_up && $whynet_cur_up != "0" ]] && q+="&up=${whynet_cur_up}"
    [[ $whynet_cur_down && $whynet_cur_down != "0" ]] && q+="&down=${whynet_cur_down}"

    whynet_url="whynet://${enc_tok}@${fmt_host}:${whynet_cur_share_port}?${q}#why666-whynet-${host_ip}"
    whynet_client_cmd="whynet client --url '${whynet_url}' --socks 127.0.0.1:1080 --http 127.0.0.1:1081"
    return 0
}

whynet_setup() {
    local want_port=${1:-auto}
    local arg2=${2:-hybrid}
    local arg3=${3:-}
    local arg4=${4:-}
    local want_up=${5:-0}
    local want_down=${6:-0}

    local want_mode="hybrid"
    local want_sni=""
    local want_token=""
    local want_ext_port=0

    # Flexible CLI parsing:
    #   yy add whynet 83                     -> listen 83, hybrid
    #   yy add whynet 83 11882               -> listen 83, NAT external port 11882, hybrid
    #   yy add whynet 83 hybrid 11882        -> listen 83, hybrid, NAT external port 11882
    #   yy add whynet 83 hybrid www.ebay.com -> listen 83, hybrid, SNI www.ebay.com
    if [[ $arg2 =~ ^[0-9]+$ && $arg2 -ge 1 && $arg2 -le 65535 ]]; then
        want_ext_port=$arg2
        want_mode="hybrid"
        want_sni=$arg3
        want_token=$arg4
    else
        want_mode=${arg2,,}
        [[ ! $want_mode || $want_mode == "auto" ]] && want_mode="hybrid"
        whynet_validate_mode "$want_mode" || err "不支持的 WhyNet 模式: $want_mode (仅支持 hybrid / race / udp / tls, 或填入 NAT 外部端口)"
        if [[ $arg3 =~ ^[0-9]+$ && $arg3 -ge 1 && $arg3 -le 65535 ]]; then
            want_ext_port=$arg3
            want_token=$arg4
        else
            want_sni=$arg3
            if [[ $arg4 =~ ^[0-9]+$ && $arg4 -ge 1 && $arg4 -le 65535 ]]; then
                want_ext_port=$arg4
            else
                want_token=$arg4
            fi
        fi
    fi

    whynet_ensure_bin
    whynet_stop_existing

    if [[ ! $want_port || $want_port == "auto" ]]; then
        is_used_port=""
        get_port
        want_port=$tmp_port
    else
        [[ ! $want_port =~ ^[0-9]+$ || $want_port -lt 1 || $want_port -gt 65535 ]] && err "无效端口: $want_port (范围 1-65535)"
        whynet_assert_port_free "$want_port"
    fi

    # WhyTLS defaults to Zero-SNI (no third-party domain needed, like AnyTLS & Hy2).
    [[ $want_sni == "auto" || $want_sni == "none" ]] && want_sni=""
    [[ ! $want_up =~ ^[0-9]+$ ]] && want_up=0
    [[ ! $want_down =~ ^[0-9]+$ ]] && want_down=0

    mkdir -m 700 -p "$is_whynet_dir"
    chmod 700 "$is_whynet_dir"

    local cert_cn="${want_sni:-localhost}"
    local kg_json
    kg_json=$("$is_whynet_bin" keygen --sni "$cert_cn" --cert "$is_whynet_cert" --key "$is_whynet_key" --json) \
        || err "生成 WhyNet 证书与密钥失败."
    chmod 600 "$is_whynet_cert" "$is_whynet_key"

    if [[ ! $want_token || $want_token == "auto" ]]; then
        want_token=$(jq -r '.token' <<<"$kg_json")
    fi

    local prev_ext_host=""
    [[ -f $is_whynet_conf ]] && prev_ext_host=$(jq -r '.ext_host // empty' "$is_whynet_conf" 2>/dev/null)

    (
        umask 077
        jq -n \
            --arg listen ":${want_port}" \
            --argjson ext_port "$want_ext_port" \
            --arg ext_host "$prev_ext_host" \
            --arg token "$want_token" \
            --arg cert "$is_whynet_cert" \
            --arg key "$is_whynet_key" \
            --arg sni "$want_sni" \
            --arg mode "$want_mode" \
            --argjson up "$want_up" \
            --argjson down "$want_down" \
            '{
                listen: $listen,
                ext_port: $ext_port,
                ext_host: $ext_host,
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

    whynet_open_firewall "$want_port"
    whynet_start_and_verify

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

    msg "\n-------------- WhyNet (WhyTLS 零SNI多连接池 + Stealth-UDP) -------------"
    msg "状态 (status)\t\t= $st"
    [[ $whynet_selfcheck_msg ]] && msg "本机握手自检\t\t= $(_green "$whynet_selfcheck_msg")"
    msg "协议 (protocol)\t\t= \e[45mwhynet (WhyTLS TCP + Stealth-UDP 双通道)\e[0m"
    msg "地址 (address)\t\t= \e[45m${whynet_cur_addr}\e[0m"
    if [[ $whynet_cur_ext_port -gt 0 && $whynet_cur_ext_port != "$whynet_cur_port" ]]; then
        msg "TCP 本机/NAT 端口\t= \e[45m${whynet_cur_port} (NAT 外部 ${whynet_cur_ext_port})\e[0m"
    else
        msg "TCP 端口 (WhyTLS)\t= \e[45m${whynet_cur_port}\e[0m"
    fi
    if [[ $whynet_cur_share_udp_port != "$whynet_cur_share_port" || $whynet_cur_udp_port != "$whynet_cur_port" ]]; then
        if [[ $whynet_cur_ext_udp_port -gt 0 && $whynet_cur_ext_udp_port != "$whynet_cur_udp_port" ]]; then
            msg "UDP 本机/NAT 端口\t= \e[45m${whynet_cur_udp_port} (NAT 外部 ${whynet_cur_ext_udp_port})\e[0m"
        else
            msg "UDP 独立端口 (QUIC)\t= \e[45m${whynet_cur_udp_port}\e[0m"
        fi
    else
        msg "UDP 端口 (Stealth-UDP)\t= \e[45m${whynet_cur_share_udp_port} (同端口)\e[0m"
    fi
    msg "加速模式 (mode)\t\t= \e[45m${whynet_cur_mode}\e[0m"
    msg "认证密钥 (token)\t= \e[45m${whynet_cur_token}\e[0m"
    if [[ $whynet_cur_sni ]]; then
        msg "可选 SNI (sni)\t\t= \e[45m${whynet_cur_sni}\e[0m"
    else
        msg "SNI 模式 (sni)\t\t= \e[45m零 SNI (WhyTLS 免域名模式)\e[0m"
    fi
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
        --arg server "${fmt_host}:${whynet_cur_share_port}" \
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
    whynet_stop_existing
    whynet_start_and_verify
    msg "\n已切换 WhyNet 加速模式: $(_green "$cur -> $new_m")\n"
    [[ ! $is_quiet ]] && whynet_info
}

whynet_change_port() {
    [[ ! -f $is_whynet_conf ]] && err "尚未配置 WhyNet 协议."
    local new_p=$1
    local new_ext=${2:-}
    whynet_stop_existing

    if [[ ! $new_p || $new_p == "auto" ]]; then
        is_used_port=""
        get_port
        new_p=$tmp_port
    else
        [[ ! $new_p =~ ^[0-9]+$ || $new_p -lt 1 || $new_p -gt 65535 ]] && err "无效端口: $new_p (范围 1-65535)"
        whynet_assert_port_free "$new_p"
    fi

    if [[ $new_ext ]]; then
        [[ ! $new_ext =~ ^[0-9]+$ || $new_ext -gt 65535 ]] && err "无效 NAT 外部端口: $new_ext (范围 0-65535, 0 表示直连)"
        (umask 077 && jq --arg l ":${new_p}" --argjson ep "$new_ext" '.listen = $l | .ext_port = $ep' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    else
        (umask 077 && jq --arg l ":${new_p}" '.listen = $l' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    fi
    chmod 600 "$is_whynet_conf"
    whynet_open_firewall "$new_p"
    whynet_start_and_verify
    msg "\n已更新 WhyNet 同端口 (TCP+UDP): $(_green "$new_p")\n"
    [[ ! $is_quiet ]] && whynet_info
}

whynet_set_udp_port() {
    [[ ! -f $is_whynet_conf ]] && err "尚未配置 WhyNet 协议."
    local new_up=${1:-}
    local new_ext_up=${2:-0}
    whynet_stop_existing

    if [[ ! $new_up || $new_up == "same" || $new_up == "0" ]]; then
        (umask 077 && jq '.udp_listen = "" | .ext_udp_port = 0' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    else
        [[ ! $new_up =~ ^[0-9]+$ || $new_up -lt 1 || $new_up -gt 65535 ]] && err "无效 UDP 端口: $new_up (范围 1-65535, 或填 0 恢复与 TCP 同端口)"
        [[ ! $new_ext_up =~ ^[0-9]+$ || $new_ext_up -gt 65535 ]] && err "无效 NAT 外部 UDP 端口: $new_ext_up"
        (umask 077 && jq --arg ul ":${new_up}" --argjson eup "$new_ext_up" '.udp_listen = $ul | .ext_udp_port = $eup' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
        whynet_open_firewall "$new_up"
    fi
    chmod 600 "$is_whynet_conf"
    whynet_start_and_verify
    msg "\n已更新 WhyNet UDP/QUIC 独立端口: $(_green "${new_up:-同 TCP 端口}")\n"
    [[ ! $is_quiet ]] && whynet_info
}

whynet_set_nat_port() {
    [[ ! -f $is_whynet_conf ]] && err "尚未配置 WhyNet 协议."
    local ext_p=${1:-0}
    [[ ! $ext_p =~ ^[0-9]+$ || $ext_p -gt 65535 ]] && err "无效 NAT 外部端口: $ext_p (范围 0-65535, 0 表示直连无转发)"
    (umask 077 && jq --argjson ep "$ext_p" '.ext_port = $ep' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    chmod 600 "$is_whynet_conf"
    msg "\n已设置 NAT 外部映射端口: $(_green "$ext_p")\n"
    [[ ! $is_quiet ]] && whynet_info
}

whynet_set_ext_host() {
    [[ ! -f $is_whynet_conf ]] && err "尚未配置 WhyNet 协议."
    local ext_h=${1:-}
    [[ $ext_h == "auto" || $ext_h == "0" || $ext_h == "clear" ]] && ext_h=""
    (umask 077 && jq --arg eh "$ext_h" '.ext_host = $eh' "$is_whynet_conf" >"${is_whynet_conf}.tmp" && mv "${is_whynet_conf}.tmp" "$is_whynet_conf")
    chmod 600 "$is_whynet_conf"
    if [[ $ext_h ]]; then
        msg "\n已设置自定义连接入口地址 (ext_host): $(_green "$ext_h")\n"
    else
        msg "\n已清除自定义入口地址, 恢复自动检测服务器公网 IP.\n"
    fi
    [[ ! $is_quiet ]] && whynet_info
}

whynet_doctor() {
    msg "\n============== WhyNet 全链路自检诊断 (doctor) =============="
    msg "1) 系统时间 (UTC): $(date -u +'%Y-%m-%d %H:%M:%S UTC')"
    if [[ -x $is_whynet_bin ]]; then
        msg "2) 内核版本: $("$is_whynet_bin" version 2>&1)"
    else
        msg "2) 内核版本: $(_red_bg "未安装 ($is_whynet_bin)")"
        return 1
    fi

    if [[ ! -f $is_whynet_conf ]]; then
        msg "3) 配置文件: $(_red_bg "不存在 ($is_whynet_conf)") — 请先运行: yy add whynet <端口>"
        return 1
    fi

    whynet_build_info
    msg "3) 配置端口: 本机监听 :${whynet_cur_port} (NAT 外部端口: ${whynet_cur_ext_port:-0}) | 模式: ${whynet_cur_mode}"

    if _is_svc_running "$is_whynet_service_name" "$is_whynet_bin"; then
        msg "4) 服务进程: $(_green "running")"
    else
        msg "4) 服务进程: $(_red_bg "stopped") — 正在尝试自动拉起..."
        whynet_start_and_verify
    fi

    msg "5) 端口监听状态 (TCP + UDP :${whynet_cur_port}):"
    if type -P ss &>/dev/null; then
        ss -tulnp 2>/dev/null | grep -E ":${whynet_cur_port}([[:space:]]|$)" || msg "   $(_yellow "(未在 ss 中检测到 :${whynet_cur_port})")"
    elif type -P netstat &>/dev/null; then
        netstat -tulnp 2>/dev/null | grep -E ":${whynet_cur_port}([[:space:]]|$)" || msg "   $(_yellow "(未在 netstat 中检测到 :${whynet_cur_port})")"
    fi

    if "$is_whynet_bin" --help 2>&1 | grep -q 'whynet check'; then
        local chk
        if chk=$("$is_whynet_bin" check -c "$is_whynet_conf" 2>&1); then
            msg "6) 本机双通道握手自检: $(_green "$chk")"
        else
            msg "6) 本机双通道握手自检: $(_red_bg "失败") -> $chk"
        fi
    else
        msg "6) 本机双通道握手自检: $(_yellow "当前 whynet 内核较旧, 请运行 yy update whynet 升级")"
    fi

    if [[ -f $is_whynet_log ]]; then
        msg "7) 最近日志 (${is_whynet_log}):"
        tail -n 15 "$is_whynet_log"
    fi

    msg "8) 客户端导入链接:"
    msg "\e[4;45m${whynet_url}\e[0m"
    msg "============================================================\n"
}

whynet_del() {
    whynet_stop_existing
    manage disable whynet &>/dev/null || true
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
        "更换端口 (随机或指定本机端口)"
        "设置 NAT VPS 外部转发端口"
        "设置自定义入口 IP / 域名 (适用 NAT 入口≠出口 或局域网)"
        "全链路自检与故障诊断 (whynet doctor)"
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
        ask string _wp "请输入本机监听端口 (直接回车随机分配): "
        whynet_change_port "${_wp:-auto}"
        ;;
    6)
        ask string _wep "请输入 NAT 外部映射端口 (填 0 取消外部映射): "
        whynet_set_nat_port "${_wep:-0}"
        ;;
    7)
        ask string _weh "请输入自定义连接入口 IP 或域名 (填 auto 恢复自动获取): "
        whynet_set_ext_host "${_weh:-auto}"
        ;;
    8) whynet_doctor ;;
    9)
        whynet_ensure_bin
        "$is_whynet_bin" bench --mb 4
        ;;
    10)
        whynet_stop_existing
        whynet_start_and_verify
        whynet_info
        ;;
    11) update whynet ;;
    12) whynet_del ;;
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
        whynet_change_port "${2:-auto}" "${3:-}"
        ;;
    udpport | udp-port | uport)
        whynet_set_udp_port "${2:-0}" "${3:-0}"
        ;;
    nat | ext | extport)
        whynet_set_nat_port "${2:-0}"
        ;;
    host | exthost | addr)
        whynet_set_ext_host "${2:-auto}"
        ;;
    check | doctor | diag)
        whynet_doctor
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
    start | restart)
        whynet_stop_existing
        whynet_start_and_verify
        msg "\nWhyNet 执行: $(_green "$1") (running)\n"
        ;;
    stop)
        whynet_stop_existing
        msg "\nWhyNet 执行: $(_green "stop")\n"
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
        err "无法识别 whynet 子命令 ($1), 用法: $is_app whynet [add|info|url|qr|client|mode|port|udpport|nat|host|doctor|bench|status|restart|log|update|del]"
        ;;
    esac
}
