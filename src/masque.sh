#!/bin/bash
# Cloudflare WARP MASQUE (HTTP/3 CONNECT-IP) account registration & config generator for why666

is_masque_cf_pubkey="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w=="

masque_urlencode() {
    local s="$1"
    if type -P python3 &>/dev/null; then
        python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$s"
    else
        printf '%s' "$s" | sed 's/+/%2B/g;s/\//%2F/g;s/=/%3D/g;s/:/%3A/g;s/,/%2C/g'
    fi
}

masque_register() {
    local endpoint_ip=${1:-162.159.198.2}
    local endpoint_port=${2:-443}
    mkdir -m 700 -p "$is_masque_dir"

    msg "$(_yellow "正在生成 ECDSA P-256 密钥对并向 Cloudflare WARP 注册 MASQUE 凭证...")"
    local tmp_dir priv_pem priv_b64 pub_b64
    tmp_dir=$(mktemp -d)
    openssl ecparam -name prime256v1 -genkey -noout -out "$tmp_dir/ec.pem" 2>/dev/null || err "openssl 生成 P-256 密钥失败"
    openssl pkcs8 -topk8 -nocrypt -in "$tmp_dir/ec.pem" -outform DER 2>/dev/null | base64 | tr -d '\n' >"$tmp_dir/priv.b64"
    openssl ec -in "$tmp_dir/ec.pem" -pubout -outform DER 2>/dev/null | base64 | tr -d '\n' >"$tmp_dir/pub.b64"
    priv_b64=$(cat "$tmp_dir/priv.b64")
    pub_b64=$(cat "$tmp_dir/pub.b64")
    rm -rf "$tmp_dir"

    local install_id tos resp v4 v6
    install_id=$(openssl rand -hex 11)
    tos=$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")
    resp=$(curl -fsSL -X POST "https://api.cloudflareclient.com/v0a2158/reg" \
        -H "Content-Type: application/json" \
        -H "CF-Client-Version: a-6.30-3596" \
        -H "User-Agent: okhttp/3.12.1" \
        -d "{\"key\":\"${pub_b64}\",\"install_id\":\"${install_id}\",\"fcm_token\":\"\",\"tos\":\"${tos}\",\"model\":\"Android\",\"serial_number\":\"${install_id}\",\"locale\":\"en_US\"}" 2>/dev/null || true)

    v4=$(printf '%s' "$resp" | jq -r '.config.interface.addresses.v4 // "172.16.0.2"' 2>/dev/null)
    v6=$(printf '%s' "$resp" | jq -r '.config.interface.addresses.v6 // ""' 2>/dev/null)
    [[ -z $v4 || $v4 == "null" ]] && v4="172.16.0.2"
    [[ $v6 == "null" ]] && v6=""

    cat >"$is_masque_conf" <<EOF
{
  "server": "${endpoint_ip}",
  "port": ${endpoint_port},
  "private_key": "${priv_b64}",
  "public_key": "${is_masque_cf_pubkey}",
  "ip": "${v4}",
  "ipv6": "${v6}",
  "uri": "https://cloudflareaccess.com",
  "sni": "www.cloudflareaccess.com",
  "mtu": 1280,
  "dns": "1.1.1.1,8.8.8.8",
  "congestion_controller": "bbr"
}
EOF
    chmod 600 "$is_masque_conf"
    masque_write_yaml
    masque_info
}

masque_write_yaml() {
    [[ ! -f $is_masque_conf ]] && return 1
    local srv port priv pub v4 v6 uri sni mtu cc
    srv=$(jq -r '.server' "$is_masque_conf")
    port=$(jq -r '.port' "$is_masque_conf")
    priv=$(jq -r '.private_key' "$is_masque_conf")
    pub=$(jq -r '.public_key' "$is_masque_conf")
    v4=$(jq -r '.ip' "$is_masque_conf")
    v6=$(jq -r '.ipv6' "$is_masque_conf")
    uri=$(jq -r '.uri' "$is_masque_conf")
    sni=$(jq -r '.sni' "$is_masque_conf")
    mtu=$(jq -r '.mtu' "$is_masque_conf")
    cc=$(jq -r '.congestion_controller' "$is_masque_conf")

    cat >"$is_masque_dir/masque-clash-h3.yaml" <<EOF
proxies:
  - name: "why666-masque-h3-${srv}-${port}"
    type: masque
    server: ${srv}
    port: ${port}
    private-key: ${priv}
    public-key: ${pub}
    ip: ${v4}
    ipv6: ${v6}
    uri: ${uri}
    mtu: ${mtu}
    udp: true
    remote-dns-resolve: true
    congestion-controller: ${cc}
    dns: [ 1.1.1.1, 8.8.8.8 ]
    sni: ${sni}
EOF
    chmod 600 "$is_masque_dir/masque-clash-h3.yaml"
}

masque_info() {
    if [[ ! -f $is_masque_conf ]]; then
        err "尚未生成 WARP MASQUE H3 凭证, 请先运行: $is_app masque add"
    fi
    local srv port priv pub v4 v6 uri sni mtu dns cc
    srv=$(jq -r '.server' "$is_masque_conf")
    port=$(jq -r '.port' "$is_masque_conf")
    priv=$(jq -r '.private_key' "$is_masque_conf")
    pub=$(jq -r '.public_key' "$is_masque_conf")
    v4=$(jq -r '.ip' "$is_masque_conf")
    v6=$(jq -r '.ipv6' "$is_masque_conf")
    uri=$(jq -r '.uri' "$is_masque_conf")
    sni=$(jq -r '.sni' "$is_masque_conf")
    mtu=$(jq -r '.mtu' "$is_masque_conf")
    dns=$(jq -r '.dns' "$is_masque_conf")
    cc=$(jq -r '.congestion_controller' "$is_masque_conf")

    local q="private-key=$(masque_urlencode "$priv")&public-key=$(masque_urlencode "$pub")&ip=$(masque_urlencode "$v4")"
    [[ -n $v6 ]] && q="${q}&ipv6=$(masque_urlencode "$v6")"
    q="${q}&uri=$(masque_urlencode "$uri")&sni=$(masque_urlencode "$sni")&mtu=${mtu}&udp=1&remote-dns-resolve=1&dns=$(masque_urlencode "$dns")&congestion-controller=${cc}"

    local link="masque://${srv}:${port}?${q}#why666-masque-h3"
    msg "\n------------- WARP MASQUE H3 节点信息 -------------"
    msg "端点: $(_green "${srv}:${port}") | IPv4: $(_green "${v4}") | IPv6: $(_green "${v6:-无}")"
    msg "Clash H3 YAML 文件: $(_yellow "${is_masque_dir}/masque-clash-h3.yaml")"
    msg "\n分享链接 (支持 NekoBox Android/OpenWrt & v2rayN macOS/Windows):"
    msg "$(_cyan "${link}")\n"
}

masque_del() {
    rm -rf "$is_masque_dir"
    msg "$(_green "已清除本地 WARP MASQUE H3 配置.")"
}

masque_menu() {
    msg "\n------------- WARP MASQUE H3 管理 -------------"
    local list=("注册 / 生成 WARP MASQUE H3 凭证" "查看 MASQUE 分享链接" "查看 Clash H3 YAML" "清除本地配置")
    ask list is_do_masque null "\n请选择:\n" "${list[@]}"
    case "$is_do_masque" in
    *注册*) masque_register ;;
    *分享*) masque_info ;;
    *YAML*) [[ -f $is_masque_dir/masque-clash-h3.yaml ]] && cat "$is_masque_dir/masque-clash-h3.yaml" || err "尚未生成 YAML" ;;
    *清除*) masque_del ;;
    esac
}

masque_main() {
    case "${1:-}" in
    add | reg | register | setup) masque_register "${@:2}" ;;
    info | url | link) masque_info ;;
    yaml) [[ -f $is_masque_dir/masque-clash-h3.yaml ]] && cat "$is_masque_dir/masque-clash-h3.yaml" || err "尚未生成 YAML" ;;
    del | remove) masque_del ;;
    *) masque_menu ;;
    esac
}
