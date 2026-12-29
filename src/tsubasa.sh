#!/bin/bash
# Tsubasa FEC + Multi-Path Obfuscated Stream Protocol management for why666

tsubasa_ensure_bin() {
    mkdir -m 700 -p "$is_tsubasa_dir"
    mkdir -p "$is_core_dir/bin" "$is_log_dir"
    if [[ -x $is_tsubasa_bin ]]; then
        if "$is_tsubasa_bin" -version &>/dev/null; then
            return 0
        fi
        msg "$(_yellow "检测到损坏的 tsubasa-tun 文件, 正在重新下载...")"
        rm -f "$is_tsubasa_bin"
    fi

    local arch_tag=""
    case "$is_arch" in
    amd64 | x86_64) arch_tag="linux-amd64" ;;
    arm64 | aarch64) arch_tag="linux-arm64" ;;
    *) err "Tsubasa 暂不支持当前架构: ${is_arch}" ;;
    esac

    msg "$(_yellow "正在获取最新版 tsubasa-tun (${arch_tag})...")"
    local latest_url tag tmp_dir archive magic
    latest_url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${is_tsubasa_repo}/releases/latest" 2>/dev/null)
    tag="${latest_url##*/}"
    [[ -z $tag || $tag == "latest" ]] && err "获取 Tsubasa 最新版本失败, 请检查网络连接."

    tmp_dir=$(mktemp -d)
    local dl_ok=0
    local cand
    for cand in \
        "https://github.com/${is_tsubasa_repo}/releases/download/${tag}/tsubasa-${tag#v}-${arch_tag}.tar.gz" \
        "https://github.com/${is_tsubasa_repo}/releases/download/${tag}/tsubasa-${arch_tag}.tar.gz" \
        "https://github.com/${is_tsubasa_repo}/releases/download/${tag}/tsubasa-tun-${arch_tag}"; do
        archive="$tmp_dir/pkg"
        rm -f "$archive"
        if curl -fsSL "$cand" -o "$archive" 2>/dev/null && [[ -s $archive ]]; then
            magic=$(head -c 2 "$archive" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
            if [[ $cand == *.tar.gz || $cand == *.tgz || $magic == "1f8b" ]]; then
                rm -rf "$tmp_dir/extract"
                mkdir -p "$tmp_dir/extract"
                if tar -xzf "$archive" -C "$tmp_dir/extract" 2>/dev/null; then
                    local found
                    found=$(find "$tmp_dir/extract" -type f -name 'tsubasa-tun' | head -n1)
                    if [[ -n $found ]]; then
                        cp -f "$found" "$is_tsubasa_bin"
                        chmod +x "$is_tsubasa_bin"
                        if "$is_tsubasa_bin" -version &>/dev/null; then
                            dl_ok=1
                            break
                        fi
                        rm -f "$is_tsubasa_bin"
                    fi
                fi
            elif [[ $magic == "7f45" ]]; then
                cp -f "$archive" "$is_tsubasa_bin"
                chmod +x "$is_tsubasa_bin"
                if "$is_tsubasa_bin" -version &>/dev/null; then
                    dl_ok=1
                    break
                fi
                rm -f "$is_tsubasa_bin"
            fi
        fi
    done
    rm -rf "$tmp_dir"

    if [[ $dl_ok -ne 1 ]]; then
        err "下载或校验 tsubasa-tun (${tag} / ${arch_tag}) 失败, 请检查 Release 资产或网络连接."
    fi
    is_tsubasa_installed=1
    is_tsubasa_ver=$("$is_tsubasa_bin" -version 2>&1 | head -n1)
    msg "$(_green "tsubasa-tun 核心就绪 (${is_tsubasa_ver:-$tag})")"
}

tsubasa_open_firewall() {
    local p=$1
    [[ ! $p =~ ^[0-9]+$ ]] && return 0
    if type -P ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${p}/udp" &>/dev/null || true
        ufw allow "${p}/tcp" &>/dev/null || true
    fi
    if type -P firewall-cmd &>/dev/null && firewall-cmd --state &>/dev/null; then
        firewall-cmd --permanent --add-port="${p}/udp" &>/dev/null || true
        firewall-cmd --permanent --add-port="${p}/tcp" &>/dev/null || true
        firewall-cmd --reload &>/dev/null || true
    fi
}

tsubasa_setup() {
    local port=${1:-}
    local password=${2:-}
    local obfs=${3:-tls}
    local look=${4:-}
    local sni=${5:-}

    tsubasa_ensure_bin

    if [[ -z $port ]]; then
        port=$(shuf -i 15300-55000 -n 1 2>/dev/null || echo 15300)
    fi
    if [[ ! $port =~ ^[0-9]+$ || $port -lt 1 || $port -gt 65535 ]]; then
        err "无效端口: ${port}"
    fi
    if [[ -z $password ]]; then
        password=$(openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi

    mkdir -m 700 -p "$is_tsubasa_dir"
    cat >"$is_tsubasa_conf" <<EOF
mode = "server"
listen = ":${port}"
tun-addr = "10.9.0.1/24"
multi = true
streams = true
fec = true
obfs = true
obfs-prefix = "${obfs}"
password = "${password}"
EOF
    if [[ -n $look ]]; then
        echo "look = \"${look}\"" >>"$is_tsubasa_conf"
    fi
    if [[ -n $sni ]]; then
        echo "look-site = \"${sni}:443\"" >>"$is_tsubasa_conf"
    fi
    chmod 600 "$is_tsubasa_conf"

    cat >"$is_tsubasa_meta" <<EOF
{"port":${port},"password":"${password}","obfs":"${obfs}","look":"${look}","sni":"${sni}"}
EOF
    chmod 600 "$is_tsubasa_meta"

    tsubasa_open_firewall "$port"
    load systemd.sh
    install_service tsubasa
    manage restart tsubasa
    sleep 1
    tsubasa_info
}

tsubasa_info() {
    if [[ ! -f $is_tsubasa_meta ]]; then
        err "尚未配置 Tsubasa 节点, 请先运行: $is_app tsubasa add"
    fi
    get_ip
    local port password obfs look sni host_disp link
    port=$(jq -r '.port' "$is_tsubasa_meta")
    password=$(jq -r '.password' "$is_tsubasa_meta")
    obfs=$(jq -r '.obfs // "tls"' "$is_tsubasa_meta")
    look=$(jq -r '.look // ""' "$is_tsubasa_meta")
    sni=$(jq -r '.sni // ""' "$is_tsubasa_meta")

    if [[ $ip == *:* ]]; then
        host_disp="[${ip}]"
    else
        host_disp="${ip}"
    fi

    local q="fec=1"
    if [[ -n $look && -n $sni ]]; then
        q="${q}&look=${look}&sni=${sni}"
    elif [[ -n $obfs && $obfs != "none" ]]; then
        q="${q}&obfs=${obfs}"
    fi
    link="tsubasa://${password}@${host_disp}:${port}?${q}#why666-tsubasa-${ip}"

    msg "\n------------- Tsubasa 节点信息 -------------"
    msg "地址: $(_green "${ip}") | 端口: $(_green "${port}") | FEC: $(_green "开启")"
    msg "密码: $(_yellow "${password}")"
    msg "\n分享链接 (支持 NekoBox Android/OpenWrt & v2rayN macOS/Windows):"
    msg "$(_cyan "${link}")\n"
}

tsubasa_del() {
    load systemd.sh
    manage stop tsubasa &>/dev/null || true
    manage disable tsubasa &>/dev/null || true
    rm -f "/lib/systemd/system/${is_tsubasa_service_name}.service" "/etc/init.d/${is_tsubasa_service_name}"
    [[ $is_systemd ]] && systemctl daemon-reload &>/dev/null || true
    rm -rf "$is_tsubasa_dir"
    msg "$(_green "已移除 Tsubasa 服务与配置.")"
}

tsubasa_menu() {
    msg "\n------------- Tsubasa 协议管理 -------------"
    local list=("安装 / 重置 Tsubasa 节点" "查看 Tsubasa 分享链接" "重启 Tsubasa" "卸载 Tsubasa")
    ask list is_do_tsubasa null "\n请选择:\n" "${list[@]}"
    case "$is_do_tsubasa" in
    *安装*) tsubasa_setup ;;
    *查看*) tsubasa_info ;;
    *重启*) load systemd.sh; manage restart tsubasa; msg "$(_green "Tsubasa 已重启")" ;;
    *卸载*) tsubasa_del ;;
    esac
}

tsubasa_main() {
    case "${1:-}" in
    add | setup | install) tsubasa_setup "${@:2}" ;;
    info | url | link) tsubasa_info ;;
    del | remove | uninstall) tsubasa_del ;;
    restart | start | stop) load systemd.sh; manage "$1" tsubasa ;;
    *) tsubasa_menu ;;
    esac
}
