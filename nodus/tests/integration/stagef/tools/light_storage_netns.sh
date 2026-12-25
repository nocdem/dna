#!/usr/bin/env bash
# light_storage_netns.sh CMD... - TEST ONLY. Runs CMD in a private user and
# network namespace (no root, the machine's own network is not touched) whose
# loopback delays every packet to or from 127.0.0.2, the light storage node of
# test_light_storage.sh; the other nodes reach each other without delay. The
# delay starts at 0 and is set by step 15 through $LS_TC. The loopback also has
# the addresses of STAGEF_PUBLIC_IPS=1 (stagef_env.sh): 203.0.113.11 to .17 for
# the nodes, .2 (delayed like 127.0.0.2) and .3 for the light node.
# Needs iproute2 (LS_TC, LS_IP: paths of tc and ip) and the sch_netem module.
set -euo pipefail
export LS_TC="${LS_TC:-$(command -v tc)}" LS_IP="${LS_IP:-$(command -v ip)}"
exec unshare -Urn bash -c '
    set -e
    "$LS_IP" link set lo up
    for a in 2 3 11 12 13 14 15 16 17; do "$LS_IP" addr add "203.0.113.$a/32" dev lo; done
    "$LS_TC" qdisc add dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    "$LS_TC" qdisc add dev lo parent 1:4 handle 40: netem delay 0ms limit 100000
    "$LS_TC" filter add dev lo parent 1: protocol ip u32 match ip src 127.0.0.2/32 flowid 1:4
    "$LS_TC" filter add dev lo parent 1: protocol ip u32 match ip dst 127.0.0.2/32 flowid 1:4
    "$LS_TC" filter add dev lo parent 1: protocol ip u32 match ip src 203.0.113.2/32 flowid 1:4
    "$LS_TC" filter add dev lo parent 1: protocol ip u32 match ip dst 203.0.113.2/32 flowid 1:4
    exec "$@"' light_storage_netns "$@"
