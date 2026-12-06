#!/bin/bash
# Entrypoint of the Ingressi CrowdSec image (docker/crowdsec/Dockerfile).
#
# Two roles, chosen by DISABLE_LOCAL_API (the image's own variable):
#
# Central / single node (DISABLE_LOCAL_API unset or false):
# 1. Installs the Ingressi-owned configuration (config.yaml.local, acquis.yaml)
#    into /etc/crowdsec, a volume, so image updates reach existing installs.
# 2. In the background, once the local API answers: registers the dashboard's
#    machine account (CROWDSEC_MACHINE_ID, default ingressi-web) with
#    CROWDSEC_MACHINE_PASSWORD, the satellite log processors listed in
#    CROWDSEC_AGENT_MACHINES and the satellite bouncers listed in
#    CROWDSEC_EXTRA_BOUNCERS, then runs the watcher ingressi-sync.sh.
#    Registration has to wait: on the first start /etc/crowdsec is empty
#    until /docker_start.sh populates it, and docker_start.sh edits
#    config.yaml until it starts crowdsec.
#
# Satellite agent (DISABLE_LOCAL_API=true, docker-compose.crowdsec-agent.yml):
# 1. Installs config.agent.yaml.local (no local API, no database) and
#    acquis.yaml. docker_start.sh writes LOCAL_API_URL, AGENT_USERNAME and
#    AGENT_PASSWORD into local_api_credentials.yaml.
# 2. In the background, once crowdsec runs: the watcher, which applies the
#    parser whitelists the dashboard (an instance sync slave) writes.
#
# Then hands over to the image's own /docker_start.sh (COLLECTIONS, PARSERS,
# BOUNCER_KEY_*, ENROLL_KEY, ... keep working as documented upstream).
set -euo pipefail

export CONFIG_FILE="${CONFIG_FILE:-/etc/crowdsec/config.yaml}"
share=/usr/local/share/ingressi

agent_mode=false
case "${DISABLE_LOCAL_API:-}" in
  true | TRUE | True | 1 | yes) agent_mode=true ;;
esac
export INGRESSI_AGENT_MODE="$agent_mode"

install -d -m 0755 /etc/crowdsec
if [ "$agent_mode" = true ]; then
  : "${LOCAL_API_URL:?LOCAL_API_URL (the central local API) is required on an agent}"
  : "${AGENT_USERNAME:?AGENT_USERNAME is required on an agent}"
  : "${AGENT_PASSWORD:?AGENT_PASSWORD is required on an agent}"
  install -m 0600 "$share/config.agent.yaml.local" /etc/crowdsec/config.yaml.local
else
  : "${CROWDSEC_DB_PASSWORD:?CROWDSEC_DB_PASSWORD is required}"
  : "${CROWDSEC_MACHINE_PASSWORD:?CROWDSEC_MACHINE_PASSWORD is required}"
  install -m 0600 "$share/config.yaml.local" /etc/crowdsec/config.yaml.local
fi
install -m 0644 "$share/acquis.yaml" /etc/crowdsec/acquis.yaml

name_re='^[A-Za-z0-9_.-]{1,64}$'

# register_agents: every "id:password" of CROWDSEC_AGENT_MACHINES as a machine.
# --force re-registers on every start, so a changed password takes effect.
register_agents() {
  local entry id password
  for entry in ${CROWDSEC_AGENT_MACHINES:-}; do
    id="${entry%%:*}"
    password="${entry#*:}"
    if [ "$id" = "$entry" ] || [ -z "$password" ] || ! [[ $id =~ $name_re ]]; then
      echo "ingressi: ignoring a CROWDSEC_AGENT_MACHINES entry: not id:password" >&2
      continue
    fi
    if cscli -c "$CONFIG_FILE" machines add "$id" --password "$password" -f /dev/null --force >/dev/null 2>&1; then
      echo "ingressi: agent machine $id registered" >&2
    else
      echo "ingressi: registering agent machine $id failed" >&2
    fi
  done
}

# register_bouncers: every "name:key" of CROWDSEC_EXTRA_BOUNCERS that is not
# registered yet. An existing bouncer keeps its key; to change it, delete the
# bouncer (cscli bouncers delete <name>) and restart.
register_bouncers() {
  local entry name key existing
  [ -n "${CROWDSEC_EXTRA_BOUNCERS:-}" ] || return 0
  existing="$(cscli -c "$CONFIG_FILE" bouncers list -o json 2>/dev/null | jq -r '.[]?.name // empty' 2>/dev/null)" || existing=""
  for entry in $CROWDSEC_EXTRA_BOUNCERS; do
    name="${entry%%:*}"
    key="${entry#*:}"
    if [ "$name" = "$entry" ] || [ -z "$key" ] || ! [[ $name =~ $name_re ]]; then
      echo "ingressi: ignoring a CROWDSEC_EXTRA_BOUNCERS entry: not name:key" >&2
      continue
    fi
    if printf '%s\n' "$existing" | grep -qxF -- "$name"; then
      continue
    fi
    if cscli -c "$CONFIG_FILE" bouncers add "$name" -k "$key" >/dev/null 2>&1; then
      echo "ingressi: bouncer $name registered" >&2
    else
      echo "ingressi: registering bouncer $name failed" >&2
    fi
  done
}

bootstrap() {
  local machine="${CROWDSEC_MACHINE_ID:-ingressi-web}"
  until cscli -c "$CONFIG_FILE" lapi status >/dev/null 2>&1; do
    sleep 2
  done
  # --force re-registers on every start, so a changed password takes effect.
  until cscli -c "$CONFIG_FILE" machines add "$machine" \
      --password "$CROWDSEC_MACHINE_PASSWORD" -f /dev/null --force >/dev/null; do
    echo "ingressi: registering machine $machine failed, retrying" >&2
    sleep 5
  done
  echo "ingressi: machine $machine registered" >&2
  register_agents
  register_bouncers
  exec /usr/local/bin/ingressi-sync.sh
}

# On an agent the central local API may be down; the parser whitelists still
# apply, so the watcher only waits for docker_start.sh to start crowdsec.
bootstrap_agent() {
  until pgrep -x crowdsec >/dev/null 2>&1; do
    sleep 2
  done
  echo "ingressi: agent mode, alerts go to the central local API" >&2
  exec /usr/local/bin/ingressi-sync.sh
}

if [ "$agent_mode" = true ]; then
  bootstrap_agent &
else
  bootstrap &
fi

exec /bin/bash /docker_start.sh "$@"
