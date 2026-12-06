# Centralised CrowdSec (several nodes)

When the proxy runs on several nodes, [CrowdSec](crowdsec.md) can be managed from one of them. The central node runs CrowdSec's local API (LAPI) and its PostgreSQL database. Every other node (a satellite) runs only a CrowdSec log processor and Caddy's bouncer:

- **Log processors.** Each node's log processor reads that node's own Caddy access log and sends its alerts to the central local API. The central node's log processor does the same.
- **Decisions.** The central local API turns every node's alerts into decisions.
- **Bouncers.** Every node's Caddy bouncer pulls the decisions from the central local API. An address banned because of traffic on one node is blocked on all of them.

Everything is managed on the central node's dashboard, under **Security events → CrowdSec**:

| Page | What it shows or changes |
| --- | --- |
| Dashboard, Alerts, Decisions | Every node's alerts and decisions: they are all in the central local API. Banning or unbanning there applies to every node. |
| Whitelists | Changes reach the satellites by [instance sync](instance-sync.md). See [Whitelists](#whitelists). |
| Settings → Connection | Every log processor and bouncer with its last heartbeat or pull. See [Checking it](#checking-it). |
| Settings → Bouncer | The bouncer switches (on, apply to all hosts, pull interval, LAPI timeout). They are instance sync settings, so they reach the satellites like each proxy host's own CrowdSec setting. |

A satellite's CrowdSec pages say that CrowdSec is managed on the central node. Its whitelists are read-only, and its Settings page shows its own connection to the central local API. With a machine account of its own ([optional](#satellite-dashboards-read-only)), its Dashboard, Alerts and Decisions pages show every node's alerts and decisions too, read-only: banning and unbanning stay on the central node.

For building and shipping the images, `.env` and the firewall, see [Production deployment](production-deployment.md).

## Requirements

- The central node is the [instance sync](instance-sync.md) master, and the satellites are its slaves (push or pull).
- The same Ingressi version, and so the same CrowdSec image, on every node.
- A private network between the nodes. The satellites reach the central node's TCP 8080 unencrypted, with their passwords and keys in it.
- JSON access logging turned on (Settings → Logging). It is synced to the satellites.

## Setting it up (three nodes)

Example addresses: node 1 (central) `10.0.0.11`, node 2 `10.0.0.12`, node 3 `10.0.0.13`. Generate every password and key with `openssl rand -hex 32` (letters and digits only).

### Node 1 (central)

In `.env`, add the [CrowdSec](crowdsec.md) variables as for a single node, then the central overlay and the satellites' credentials:

```env
COMPOSE_FILE=docker-compose.yml:docker-compose.crowdsec.yml:docker-compose.crowdsec-central.yml
CROWDSEC_BOUNCER_KEY=<key of node 1's Caddy>
CROWDSEC_MACHINE_PASSWORD=<password>
CROWDSEC_DB_PASSWORD=<password>

# This node's private address: the local API is published there only.
CROWDSEC_LAPI_BIND=10.0.0.11
# The satellites' log processors, id:password, space-separated
# (and their dashboards' read-only accounts, if any: see below).
CROWDSEC_AGENT_MACHINES="waf-node2:<password 2> waf-node3:<password 3>"
# The satellites' Caddy bouncers, name:key, space-separated.
CROWDSEC_EXTRA_BOUNCERS="caddy-node2:<key 2> caddy-node3:<key 3>"
```

`docker compose up -d --build` publishes the local API on `10.0.0.11:8080` only. On every start it registers the log processors: a changed password takes effect at the next start. It registers a bouncer only on the first start that lists it.

Allow only the satellites to reach the local API, for example:

```bash
ufw allow from 10.0.0.12 to any port 8080 proto tcp
ufw allow from 10.0.0.13 to any port 8080 proto tcp
```

With rootless Docker, ufw rules apply to published ports as to any other service. With rootful Docker, published ports bypass ufw: filter in the `DOCKER-USER` iptables chain instead. [Production deployment](production-deployment.md#firewall) has a complete rule set.

### Nodes 2 and 3 (satellites)

In `.env`, use the agent overlay **instead of** `docker-compose.crowdsec.yml`, with this node's entries from the central node's lists:

```env
COMPOSE_FILE=docker-compose.yml:docker-compose.crowdsec-agent.yml
CROWDSEC_CENTRAL_LAPI_URL=http://10.0.0.11:8080
# This node's pair in CROWDSEC_AGENT_MACHINES.
CROWDSEC_AGENT_ID=waf-node2
CROWDSEC_AGENT_PASSWORD=<password 2>
# This node's key in CROWDSEC_EXTRA_BOUNCERS.
CROWDSEC_BOUNCER_KEY=<key 2>
```

There is no `CROWDSEC_MACHINE_PASSWORD` or `CROWDSEC_DB_PASSWORD` on a satellite. `docker compose up -d --build` then starts:

- a `crowdsec` container with no local API, no database and no central API registration;
- the dashboard with `CROWDSEC_ROLE=agent`. The Caddy configuration it builds points the bouncer at `CROWDSEC_CENTRAL_LAPI_URL` with this node's key.

### Satellite dashboards (read-only)

Optional. For a satellite's dashboard to show every node's alerts and decisions, give it a machine account of its own on the central local API. It is named `ingressi-web-` and the satellite's `CROWDSEC_AGENT_ID`. On the central node, add it to `CROWDSEC_AGENT_MACHINES` and restart `crowdsec`:

```env
CROWDSEC_AGENT_MACHINES="waf-node2:<password 2> ingressi-web-waf-node2:<password 2w> waf-node3:<password 3> ingressi-web-waf-node3:<password 3w>"
```

On the satellite, set its password and recreate `web`:

```env
CROWDSEC_WEB_MACHINE_PASSWORD=<password 2w>
```

The satellite's Dashboard, Alerts and Decisions pages then read the central local API. They are read-only: the ban and unban buttons are hidden, and the dashboard and the REST API refuse to change a decision there (HTTP 409). Its Settings page shows the account under **Dashboard sign-in**. The central node's Settings page does not list these accounts as log processors. The Decisions page's counts by origin come from CrowdSec's metrics, which a satellite does not have.

The nodes can start in any order. A satellite's log processor retries until the central local API answers.

Other overlays can be listed in `COMPOSE_FILE` too, separated by `:`, for example the [centralised analytics](clickhouse-cluster.md) ones.

## Whitelists

The whitelists are edited on the central node. Each change is pushed to the slaves at once, and the periodic sync sends them again. On each satellite, the dashboard writes them to the shared `crowdsec-managed` volume. The watcher in the `crowdsec` container then tests them, applies them and reloads CrowdSec, as on a single node.

- **AS number, country and expression whitelists** are parser whitelists. Every node's log processor applies them, so matching requests raise no alert anywhere.
- **IP and CIDR whitelists** are parser whitelists on every node too. They are also in the `ingressi` allowlist of the central local API, which checks the alerts of every node against it and keeps the community blocklist from banning those addresses. A satellite has no allowlist of its own.

A satellite's Whitelists page shows the master's whitelists and whether this node's CrowdSec applied them. Its REST API answers `409` to changes.

## Checking it

On the central node, **CrowdSec → Settings → Connection** lists every log processor (`waf-node2`, `waf-node3`, and the central node's own) and every bouncer (`ingressi_caddy`, `caddy-node2`, `caddy-node3`). Each one has its address, version, last heartbeat or pull, and a state:

| State | Log processor | Bouncer |
| --- | --- | --- |
| Connected | Heartbeat within 3 minutes | Pull within 3 pull intervals (at least 3 minutes) |
| Late | No heartbeat for over 3 minutes | No pull for over 3 pull intervals |
| Offline | No heartbeat for over 10 minutes, never, or not validated | No pull for over 10 pull intervals (at least 10 minutes), never, or revoked |

The list comes from CrowdSec's status, which the watcher refreshes every minute. Dashboards are left out: their machine accounts (`ingressi-web`, `ingressi-web-<node>`), and the bouncers CrowdSec creates by itself when a dashboard looks up an address with a bouncer key from another address than Caddy's. `cscli bouncers list` shows those as `ingressi_caddy@<address>`, with type `ingressi-dashboard` (`Bun` for older versions); `cscli bouncers delete 'ingressi_caddy@<address>'` removes one, and a later lookup creates it again.

The same from a shell, on the central node:

```bash
docker compose exec crowdsec cscli machines list
docker compose exec crowdsec cscli bouncers list
```

and on a satellite:

```bash
docker compose exec crowdsec cscli lapi status
```

A satellite's own **Settings → Connection** shows whether the central local API accepts this node's bouncer key, and whether its `crowdsec` container is running.

To test the whole chain, send a scan from a test address to a host on node 2, for example many requests for missing paths. The alert appears under **Alerts** on the central node. The address is then blocked on all three nodes within a pull interval (60 seconds by default).

## Rotating credentials

| Credential | How |
| --- | --- |
| A satellite's log processor password | Change it in `CROWDSEC_AGENT_MACHINES` on the central node and in `CROWDSEC_AGENT_PASSWORD` on the satellite. Restart `crowdsec` on both. |
| A satellite's bouncer key | Change it in `CROWDSEC_EXTRA_BOUNCERS` and in the satellite's `CROWDSEC_BOUNCER_KEY`. On the central node, run `docker compose exec crowdsec cscli bouncers delete caddy-node2` and restart `crowdsec`. Then restart the satellite's `web`. |
| Removing a satellite | Remove its entries from both lists. Run `cscli machines delete waf-node2` and `cscli bouncers delete caddy-node2` on the central node. |

## When the central node is down

- **Bouncers.** Each satellite's bouncer keeps the decisions it already pulled, in memory, and keeps serving traffic (`enable_hard_fails` is off). It picks up new decisions once the central local API answers again.
- **Log processors.** They keep parsing, but cannot send alerts until the central node is back, so new attacks are not banned meanwhile.
- **Everything else.** The WAF, rate limiting and the other protections work on every node as usual.
- **Caveat.** A Caddy configuration apply on a satellite while the central node is down starts the bouncer with no decisions until it reaches the central node again. See [Limits](crowdsec.md#limits).

## Turning it off

- **On a satellite:** remove `docker-compose.crowdsec-agent.yml` from `COMPOSE_FILE` and run `docker compose up -d --remove-orphans`. The bouncer is then off on that node.
- **On the central node:** remove `docker-compose.crowdsec-central.yml`. CrowdSec keeps working for that node alone, and the local API is no longer published.
