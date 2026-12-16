#!/usr/bin/env bash
# End-to-end test of the topology in compose.yaml:
#   1. every node reaches every other node's mesh address, NATed ones included
#   2. a restarted daemon keeps the node's key and tunnels
#   3. a node whose interface address, link or whole interface is taken away sets it up again,
#      and no mesh API call leaves a node outside the tunnel meanwhile
#   4. rebooted nodes (new keys) rejoin with their old mesh addresses
#   5. with a node down, the mesh keeps working and a new node still joins (one that doesn't publish)
#   6. after every node reboots at once, the cluster forms again with the same addresses
#   7. Terraform reads the roster through the provider, twice, and leaves nothing behind
#   8. the CLI reads the roster too, and finds the first reachable node
# KEEP=1 leaves the containers running afterwards.
set -euo pipefail
cd "$(dirname "$0")"

compose() { docker compose -p underlay-test "$@"; }

cleanup() {
  if [ "${KEEP:-}" != 1 ]; then
    compose --profile late --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  for n in $(compose ps --services); do
    echo "--- $n" >&2
    compose logs --tail 30 "$n" >&2 || true
  done
  exit 1
}

# What the kernel says: the daemon has no state or interface of its own to ask
mesh_ip() { compose exec -T "$1" ip -o addr show dev underlay0 2>/dev/null | awk '{print $4; exit}' | cut -d/ -f1; }
public_key() { compose exec -T "$1" wg show underlay0 public-key 2>/dev/null; }

# "name=ip" for each node
addresses() {
  local n
  for n in "$@"; do echo "$n=$(mesh_ip "$n")"; done
}

# "name=key" for each node
keys() {
  local n
  for n in "$@"; do echo "$n=$(public_key "$n")"; done
}

# Fails unless every node in "$@" has a key other than in $1 (a `keys` listing)
new_keys() {
  local before=$1 n
  shift
  for n in "$@"; do
    if grep -qx "$(keys "$n")" <<<"$before"; then fail "$n kept its key across a reboot"; fi
  done
  echo "  new keys: $*"
}

# Fails unless every node in "$@" has the key it had in $1
same_keys() {
  local before=$1 n
  shift
  for n in "$@"; do
    grep -qx "$(keys "$n")" <<<"$before" || fail "$n has a new key"
  done
  echo "  same keys: $*"
}

# Whether every node in "$@" can ping every other one's mesh address
full_mesh() {
  local ips=() a b i j ip
  for a in "$@"; do
    ip=$(mesh_ip "$a") || return 1
    [ -n "$ip" ] || return 1
    ips+=("$ip")
  done
  i=0
  for a in "$@"; do
    j=0
    for b in "$@"; do
      if [ "$i" != "$j" ]; then
        compose exec -T "$a" ping -c1 -W1 "${ips[$j]}" >/dev/null 2>&1 || { echo "  $a -> $b (${ips[$j]}) not yet"; return 1; }
      fi
      j=$((j + 1))
    done
    i=$((i + 1))
  done
}

wait_full_mesh() {
  local deadline=$((SECONDS + ${TIMEOUT:-180}))
  until full_mesh "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || fail "no full mesh between $*"
    sleep 3
  done
  echo "  full mesh: $*"
}

# Whether every node in "$@" but $1 can connect to $1's mesh API
api_open() {
  local to=$1 ip a
  shift
  ip=$(mesh_ip "$to")
  [ -n "$ip" ] || return 1
  for a in "$@"; do
    [ "$a" != "$to" ] || continue
    compose exec -T "$a" timeout 3 bash -c "exec 3<>/dev/tcp/$ip/51822" 2>/dev/null ||
      { echo "  $a -> $to's mesh API ($ip) not yet"; return 1; }
  done
}

wait_api_open() {
  local deadline=$((SECONDS + ${TIMEOUT:-180}))
  until api_open "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || fail "$1's mesh API isn't reachable from every one of ${*:2}"
    sleep 3
  done
  echo "  every node reaches $1's mesh API"
}

same_addresses() {
  local before=$1
  shift
  local after
  after=$(addresses "$@")
  [ "$before" = "$after" ] || fail "mesh addresses changed:"$'\n'"$before"$'\n'"->"$'\n'"$after"
  echo "  same mesh addresses: $*"
}

# Each node's peers by name, at the endpoint WireGuard uses for them
summary() {
  local table n line
  table=$(addresses "$@")
  for n in "$@"; do
    line="$n $(mesh_ip "$n"):"
    while read -r _ _ endpoint allowed _; do
      line="$line $(grep "=${allowed%/*}\$" <<<"$table" | cut -d= -f1)@$endpoint"
    done < <(compose exec -T "$n" wg show underlay0 dump | tail -n +2)
    echo "  $line"
  done
}

NODES=(pub0 pub1 pub2 nat0 nat1)

compose build
echo "UNDERLAY_JOIN_TOKEN=ul2:$(head -c 32 /dev/urandom | base64):100.64.0.0/10" >join.env

echo "== 1. full mesh"
compose up -d
wait_full_mesh "${NODES[@]}"
summary "${NODES[@]}"
before=$(addresses "${NODES[@]}")
before_keys=$(keys "${NODES[@]}")

echo "== 2. daemon restarts"
compose exec -T pub1 pkill -x underlayd
compose exec -T nat1 pkill -x underlayd
sleep 3
wait_full_mesh "${NODES[@]}"
same_keys "$before_keys" pub1 nat1
same_addresses "$before" "${NODES[@]}"

echo "== 3. an address, a link and an interface taken away"
# Without the mesh's route, a mesh API call has to fail, not leave by the default route: every
# node drops and counts any that does
leak_rule=(OUTPUT ! -o underlay0 -d 100.64.0.0/10 -p tcp --dport 51822 -j DROP)
for n in "${NODES[@]}"; do compose exec -T "$n" iptables -I "${leak_rule[@]}"; done
compose exec -T pub2 ip addr flush dev underlay0
wait_full_mesh "${NODES[@]}"
same_addresses "$before" "${NODES[@]}"
pub2_log=$(compose logs --no-log-prefix pub2 2>/dev/null)
grep -q "lost its address" <<<"$pub2_log" ||
  fail "pub2 came back without noticing its address was gone"
echo "  pub2 set its address up again"
# Set down, the interface keeps its IPv4 address, but the route that brings the mesh to it goes
compose exec -T pub0 ip link set underlay0 down
wait_full_mesh "${NODES[@]}"
pub0_log=$(compose logs --no-log-prefix pub0 2>/dev/null)
grep -q "underlay0 is down" <<<"$pub0_log" ||
  fail "pub0 came back without noticing its interface was down"
echo "  pub0 set its interface up again"
# Created again, the interface has a new index: pings get through, but a mesh API still bound to
# the old one would refuse every connection
compose exec -T pub1 ip link del underlay0
wait_full_mesh "${NODES[@]}"
same_addresses "$before" "${NODES[@]}"
wait_api_open pub1 "${NODES[@]}"
for n in "${NODES[@]}"; do
  leaked=$(compose exec -T "$n" iptables -L OUTPUT -n -v -x | awk '/dpt:51822/ { print $1 }')
  [ "$leaked" = 0 ] || fail "$n sent $leaked mesh API packets outside the tunnel"
  compose exec -T "$n" iptables -D "${leak_rule[@]}"
done
echo "  no mesh API call left a node outside the tunnel"

echo "== 4. reboots"
compose restart nat0 pub0
wait_full_mesh "${NODES[@]}"
same_addresses "$before" "${NODES[@]}"
new_keys "$before_keys" nat0 pub0

echo "== 5. a node down, a node joining"
compose stop pub0
wait_full_mesh pub1 pub2 nat0 nat1
compose --profile late up -d pub3
wait_full_mesh pub1 pub2 nat0 nat1 pub3
compose start pub0
wait_full_mesh "${NODES[@]}" pub3
before=$(addresses "${NODES[@]}" pub3)
before_keys=$(keys "${NODES[@]}" pub3)

echo "== 6. everyone reboots"
compose restart "${NODES[@]}" pub3
wait_full_mesh "${NODES[@]}" pub3
same_addresses "$before" "${NODES[@]}" pub3
new_keys "$before_keys" "${NODES[@]}" pub3
summary "${NODES[@]}" pub3
echo "  how it re-formed:"
compose logs --no-log-prefix --since 5m "${NODES[@]}" pub3 2>/dev/null |
  grep -oE "(starting the cluster as|merged with|admitted by|rejoined with a new key|refused|recovered the roster).*" | sort | uniq -c | sed 's/^/   /'
# pub3 joined and rejoined through the record, but never listed itself or seeded
pub3_log=$(compose logs --no-log-prefix pub3 2>/dev/null)
grep -q "not publishing" <<<"$pub3_log" || fail "pub3 didn't read UNDERLAY_PUBLISH=false"
if grep -qE "published the cluster record|starting the cluster as" <<<"$pub3_log"; then
  fail "pub3 published the cluster record with UNDERLAY_PUBLISH=false"
fi
echo "  pub3 joined twice without publishing"

echo "== 7. Terraform reads the roster without joining"
# The checks are preconditions in terraform/main.tf, which plan evaluates. The second run finds
# the same members: the first one's queries left nothing in the roster.
nodes=$(printf '"%s",' "${NODES[@]}" pub3)
log=$(mktemp)
for run in 1 2; do
  compose run --rm tf plan -input=false -lock=false -no-color -var "nodes=[${nodes%,}]" >"$log" 2>&1 ||
    { cat "$log" >&2; fail "terraform plan $run failed"; }
done
grep -q "underlay_roster.mesh: Opening" "$log" || { cat "$log" >&2; fail "terraform didn't open the roster"; }
rm -f "$log"
echo "  the provider read the roster twice: every node up, nobody else"

echo "== 8. the CLI reads the roster without joining"
want=$(printf '%s\n' "${NODES[@]}" pub3 | sort)
got=$(compose run --rm -T cli roster | awk 'NR > 1 { print $1 }' | sort) || fail "the CLI couldn't read the roster"
[ "$got" = "$want" ] || fail "the CLI's roster is $(echo $got), not $(echo $want)"
# Same as the provider's probe: absent isn't a member, nat0 has no public address, pub0 answers
reachable=$(compose run --rm -T cli reachable --port 51821 absent nat0 pub0 pub1) ||
  fail "the CLI found no reachable node"
[ "$reachable" = 198.51.100.10 ] || fail "the CLI found $reachable reachable, not pub0 (198.51.100.10)"
echo "  the CLI listed every node up and found pub0 reachable"

echo "PASS"
