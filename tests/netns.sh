#!/usr/bin/env bash
# Run after cargo build --bins. Each router has its own disposable network stack.
set -euo pipefail
case "${1-}" in
    esp|at|clear-peer|restart|no-helper|jumbo|ownership|reconcile|retry) ;;
    *) echo "usage: $0 esp|at|clear-peer|restart|no-helper|jumbo|ownership|reconcile|retry" >&2; exit 2 ;;
esac
exec unshare --user --map-root-user --net bash -seu -o pipefail -- "$1" <<'ROUTERS'
work=$(mktemp -d)
unshare --net sleep 90 &
ns=$!
pids=()
cleanup() {
    for pid in "${pids[@]}" "$ns"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    tail -n 8 "$work"/*.log 2>/dev/null || true
    rm -rf -- "$work"
}
trap cleanup EXIT
for attempt in {1..50}; do
    [[ $(readlink "/proc/$ns/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
    sleep .05
done
[[ $(readlink "/proc/$ns/ns/net") != "$(readlink /proc/self/ns/net)" ]]
ip link add lan1 type veth peer name lan2 netns "$ns"
for id in 1 2; do
    run=()
    if [ "$id" = 2 ]; then run=(nsenter -t "$ns" -n); fi
    "${run[@]}" ip link set lo up
    "${run[@]}" ip address add "10.0.0.$id/32" dev lo
    "${run[@]}" ip -6 address add "2001:db8::$id/128" dev lo nodad
    "${run[@]}" ip link set "lan$id" addrgenmode none
    "${run[@]}" ip link set "lan$id" up
    "${run[@]}" ip address add "10.1.1.$id/24" dev "lan$id"
    "${run[@]}" ip -6 address add "fe80::$id/64" dev "lan$id" nodad
    if [[ $1 == jumbo ]]; then "${run[@]}" ip link set "lan$id" mtu 9000; fi
    if [[ ( $1 == ownership || $1 == retry ) && $id == 1 ]]; then
        ip -4 route add 10.0.0.2/32 dev lo metric 10 proto static
    fi
    helper=0
    if [[ $1 == restart ]]; then helper=20; fi
    cat > "$work/$id.yaml" <<CFG
router_id: 10.0.0.$id
ipv6: true
redistribute_connected: false
hello_interval: 1
dead_interval: 4
restart_helper_secs: ${helper}

interfaces:
  - name: lo
    passive: true
  - name: lan$id
    instance_id: 7
CFG
    if [[ $1 == esp || ( $1 == clear-peer && $id == 1 ) ]]; then
        echo '    ipsec_reqid: 55' >> "$work/$id.yaml"
        if [ "$id" = 1 ]; then key=0x$(openssl rand -hex 20); fi
        for to in ff02::5 ff02::6 fe80::1 fe80::2; do
            case "$to" in ff02::5) spi=501;; ff02::6) spi=502;; fe80::1) spi=503;; fe80::2) spi=504;; esac
            "${run[@]}" ip xfrm state add src :: dst "$to" proto esp spi "$spi" reqid 55 mode transport aead 'rfc4106(gcm(aes))' "$key" 128
        done
    elif [ "$1" = at ]; then
        echo "    auth_v3: {sa_id: 2, key: test-only-link, epoch_file: $work/$id.epoch}" >> "$work/$id.yaml"
    fi
    flags=()
    if [[ $1 == restart || $1 == no-helper ]]; then flags=(--restart-grace 20); fi
    "${run[@]}" target/debug/ospfd "${flags[@]}" </dev/null -c "$work/$id.yaml" --control-socket "$work/$id.sock" >"$work/$id.log" 2>&1 &
    pids+=("$!")
done

wait_route() {
    for attempt in {1..60}; do
        if ip "$1" route show proto 188 | grep -Fq "$2 via"; then return 0; fi
        sleep .25
    done
    target/debug/ospfctl --socket "$work/1.sock" neighbors
    return 1
}
if [[ $1 == ownership || $1 == retry ]]; then
    wait_route -6 2001:db8::2
    for attempt in {1..60}; do
        if nsenter -t "$ns" -n ip -4 route show proto 188 | grep -Fq '10.0.0.1 via'; then break; fi
        sleep .25
    done
    nsenter -t "$ns" -n ip -4 route show proto 188 | grep -F '10.0.0.1 via'
    sleep 1
    ip -4 route show exact 10.0.0.2/32 | grep 'proto static'
    if [[ $1 == retry ]]; then
        routes=$(target/debug/ospfctl --socket "$work/1.sock" routes)
        ip -4 route del 10.0.0.2/32 proto static metric 10
        for attempt in {1..32}; do
            if ip -4 route show proto 188 | grep -Fq '10.0.0.2 via'; then break; fi
            sleep .25
        done
        echo "$routes"
        [[ $routes != *10.0.0.2* && $routes == *2001:db8::2* ]]
        ip -4 route show proto 188 | grep -F '10.0.0.2 via'
        target/debug/ospfctl --socket "$work/1.sock" routes | grep -F '10.0.0.2'
        exit 0
    fi
    kill -TERM "${pids[0]}"
    wait "${pids[0]}"
    ip -4 route show exact 10.0.0.2/32 | grep 'proto static'
    exit 0
fi
wait_route -4 10.0.0.2
if [[ $1 == clear-peer ]]; then
    sleep 5
    for id in 1 2; do
        neighbors=$(target/debug/ospfctl --socket "$work/$id.sock" neighbors)
        [[ $neighbors == *Full* && $neighbors != *ipv6* ]]
    done
    exit 0
fi
wait_route -6 2001:db8::2
if [[ $1 == reconcile ]]; then
    ip -6 route del 2001:db8::2/128 proto 188
    ip -4 route del 10.0.0.2/32 proto 188
    target/debug/ospfctl --socket "$work/1.sock" reload
    wait_route -6 2001:db8::2
    wait_route -4 10.0.0.2
    # The periodic refresh must also repair drift without an explicit reload.
    ip -4 route del 10.0.0.2/32 proto 188
    for attempt in {1..140}; do
        if ip -4 route show proto 188 | grep -Fq '10.0.0.2 via'; then exit 0; fi
        sleep .25
    done
    exit 1
fi
if [[ $1 == jumbo ]]; then
    nsenter -t "$ns" -n bash -eu <<'LINKS'
for i in {1..140}; do
    ip link add test$i type dummy
    ip link set test$i up
    ip address add "172.16.$i.1/24" dev test$i
    ip -6 address add "2001:db8:$i::1/64" dev test$i nodad
done
LINKS
    sed -i 's/redistribute_connected: false/redistribute_connected: true/' "$work/2.yaml"
    target/debug/ospfctl --socket "$work/2.sock" reload
    for attempt in {1..60}; do
        if [[ $(ip -4 route show proto 188 | wc -l) == 141 && $(ip -6 route show proto 188 | wc -l) == 141 ]]; then exit 0; fi
        sleep .25
    done
    exit 1
fi
if [[ $1 == esp ]]; then
    ip -s xfrm state list nokeys | grep -E '[1-9][0-9]*\(packets\)'
fi
if [[ $1 == no-helper ]]; then
    kill -USR2 "${pids[0]}"
    sleep 4
    grep -q 'grace requests timed out' "$work/1.log"
    [[ ! -e $work/1.sock.restart ]]
    wait_route -4 10.0.0.2
fi
if [[ $1 == restart ]]; then
    kill -USR2 "${pids[0]}"
    wait "${pids[0]}"
    sleep 5
    ip -6 route show proto 188 | grep -F '2001:db8::2 via'
    nsenter -t "$ns" -n ip -6 route show proto 188 | grep -F '2001:db8::1 via'
    nsenter -t "$ns" -n ip -4 route show proto 188 | grep -F '10.0.0.1 via'
    target/debug/ospfd --restart-grace 20 -c "$work/1.yaml" --control-socket "$work/1.sock" </dev/null >>"$work/1.log" 2>&1 &
    pids[0]=$!
    for attempt in {1..48}; do
        if grep -q 'graceful restart completed' "$work/1.log"; then break; fi
        sleep .25
    done
    grep -q 'graceful restart completed' "$work/1.log"
    wait_route -4 10.0.0.2
    wait_route -6 2001:db8::2
fi
nsenter -t "$ns" -n ip -6 address add 2001:db8::22/128 dev lo nodad
wait_route -6 2001:db8::22
ip link set lan1 down
for attempt in {1..40}; do
    if target/debug/ospfctl --socket "$work/1.sock" health | grep -q '"routes":0'; then break; fi
    sleep .25
done
target/debug/ospfctl --socket "$work/1.sock" health | grep '"routes":0'
[[ -z $(ip -6 route show proto 188) && -z $(ip -4 route show proto 188) ]]
ROUTERS
