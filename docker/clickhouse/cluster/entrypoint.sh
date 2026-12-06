#!/bin/sh
# ClickHouse on the central node of centralised analytics
# (documentation/clickhouse-cluster.md). docker-compose.clickhouse-central.yml
# runs this in place of the image's entrypoint: it writes the cluster
# `waf_cluster` into ClickHouse's config.d, then starts the image's own
# /entrypoint.sh.
#
# CH_SHARD_HOSTS: the private addresses of the OTHER nodes' ClickHouse,
# separated by spaces or commas, each with an optional :port (default 9000;
# IPv6 as [address] or [address]:port). This server is always the first shard,
# so it must not be listed. One shard per node, one replica per shard.
#
# No secrets in the file: the user and password come from the container's
# environment (from_env), the same CLICKHOUSE_USER / CLICKHOUSE_PASSWORD as
# on every node.

set -eu

out="${CH_REMOTE_SERVERS_FILE:-/etc/clickhouse-server/config.d/remote-servers.xml}"
next="${CH_ENTRYPOINT:-/entrypoint.sh}"

fail() {
  echo "clickhouse-cluster: $*" >&2
  exit 1
}

[ -n "${CLICKHOUSE_PASSWORD:-}" ] || fail "set CLICKHOUSE_PASSWORD in .env, or remove clickhouse from COMPOSE_PROFILES"

replica() {
  cat <<EOF
        <shard>
            <replica>
                <host>$1</host>
                <port>$2</port>
                <user from_env="CLICKHOUSE_USER"/>
                <password from_env="CLICKHOUSE_PASSWORD"/>
            </replica>
        </shard>
EOF
}

shards="$(replica localhost 9000)"
seen=" "
count=0
for entry in $(printf '%s' "${CH_SHARD_HOSTS:-}" | tr ',' ' '); do
  case "$entry" in
    \[*\]:*) host="${entry%%]:*}"; host="${host#\[}"; port="${entry##*]:}" ;;
    \[*\]) host="${entry#\[}"; host="${host%]}"; port=9000 ;;
    *:*:*) fail "CH_SHARD_HOSTS: write the IPv6 address $entry as [$entry]" ;;
    *:*) host="${entry%%:*}"; port="${entry##*:}" ;;
    *) host="$entry"; port=9000 ;;
  esac
  case "$entry" in
    \[*) case "$host" in '' | *[!0-9A-Fa-f:.]*) fail "CH_SHARD_HOSTS: $entry is not an address" ;; esac ;;
    *) case "$host" in '' | -* | *[!A-Za-z0-9.-]*) fail "CH_SHARD_HOSTS: $entry is not a host name or address" ;; esac ;;
  esac
  case "$port" in '' | *[!0-9]*) fail "CH_SHARD_HOSTS: $entry has no valid port" ;; esac
  [ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail "CH_SHARD_HOSTS: $entry has no valid port"
  case "$host" in
    localhost | 127.* | ::1 | 0:0:0:0:0:0:0:1) fail "CH_SHARD_HOSTS: $entry is this server, which is always the first shard; list only the other nodes" ;;
  esac
  case "$seen" in *" $host:$port "*) continue ;; esac
  seen="$seen$host:$port "
  shards="$shards
$(replica "$host" "$port")"
  count=$((count + 1))
done
[ "$count" -gt 0 ] || fail "CH_SHARD_HOSTS is empty: set it to the other nodes' private addresses"

tmp="$out.tmp.$$"
cat >"$tmp" <<EOF
<?xml version="1.0"?>
<!-- Written by docker/clickhouse/cluster/entrypoint.sh from CH_SHARD_HOSTS at every start; do not edit. -->
<clickhouse>
    <remote_servers>
        <waf_cluster>
$shards
        </waf_cluster>
    </remote_servers>
</clickhouse>
EOF
chmod 0644 "$tmp"
mv -f "$tmp" "$out"
echo "clickhouse-cluster: waf_cluster = this server + $count node(s):$seen" >&2

exec "$next" "$@"
