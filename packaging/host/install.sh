#!/usr/bin/env bash
# 主机版安装：在解开的安装包里以 root 运行，可重复执行。
# Installs the host edition: run as root from the unpacked package; safe to
# run again, which is also how a new version is installed.
#
#   ./packaging/host/install.sh [--gateway NAME] [--console ADDRESS] [--console-hosts H]
#                              [--no-postgres] [--no-start]
#
#   --gateway NAME     the gateway this host runs, as named in mxwaf.json (default main)
#   --console ADDRESS  where the console listens, a loopback address (default 127.0.0.1:9443)
#   --console-hosts H  names or addresses the console is reached by through this host's
#                      gateway, comma-separated, no port (default none: this host only)
#   --no-postgres      use a database of your own: put the three connection strings in
#                      /etc/mxwaf/db/{store,reader,ui}.dsn before starting
#   --no-start         install and configure, but start nothing
#
# What exists already is kept: configuration, keys, passwords, certificates
# and the database are made only when missing. Programs go to
# /opt/mxwaf/<version>, and /opt/mxwaf/current is switched to them.
set -euo pipefail
umask 022

GATEWAY=""
CONSOLE=""
CONSOLE_HOSTS=unset
POSTGRES=yes
START=yes
while [ $# -gt 0 ]; do
  case "$1" in
    --gateway) GATEWAY=${2:?}; shift 2 ;;
    --console) CONSOLE=${2:?}; shift 2 ;;
    --console-hosts) CONSOLE_HOSTS=${2?}; shift 2 ;;
    --no-postgres) POSTGRES=no; shift ;;
    --no-start) START=no; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

die() { echo "install: $*" >&2; exit 1; }
step() { echo "==> $*"; }

[ "$(id -u)" = 0 ] || die "run as root"
PKG=$(cd "$(dirname "$0")/../.." && pwd)
# Commands run as other users (postgres, mxwaf) start where we are; a
# directory they cannot enter makes each of them complain.
cd /
for f in bin/envoy bin/mxwaf-controlplane-file bin/mxwaf-render bin/mxwaf-events bin/mxwaf-eventstore bin/mxwaf-rules lib/libmxwaf.so share/crs/crs-setup.conf share/crs/mxwaf-setup.conf share/crs/mxwaf-defaults.conf share/crs/inventory.json share/ui/index.html share/geoip/dbip-country-lite.mmdb packaging/host/mxwaf-pki; do
  [ -e "$PKG/$f" ] || die "not an unpacked MXWAF package: $PKG/$f is missing"
done
command -v systemctl >/dev/null || die "systemd is required"
command -v openssl >/dev/null || die "openssl is required"

# Every binary is built for glibc 2.34 at most (Rocky Linux 9).
glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')
[ -n "$glibc" ] || die "glibc not found; this package needs glibc 2.34 or later"
if [ "$(printf '%s\n2.34\n' "$glibc" | sort -V | head -n 1)" != 2.34 ]; then
  die "glibc $glibc is older than 2.34"
fi
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
case "$(basename "$PKG")" in
  *-linux-"$arch") ;;
  *-linux-*) die "this package is for another architecture than $arch" ;;
esac

VERSION=$("$PKG/bin/mxwaf-controlplane-file" -version)
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+-]*$ ]] || die "unexpected version string: $VERSION"

# The units read /etc/sysconfig/mxwaf; on a system without that directory
# it is made.
SYSCONFIG=/etc/sysconfig/mxwaf
install -d -m 0755 /etc/sysconfig

# --- users -----------------------------------------------------------------
step "users"
# Users this installer made, so that --purge removes those and no other.
made_users=$( [ -r "$SYSCONFIG" ] && sed -n 's/^MXWAF_MADE_USERS=\([a-z -]*\)$/\1/p' "$SYSCONFIG" | tail -n 1 || true)
defs() { awk -v k="$1" '$1 == k {print $2}' /etc/login.defs 2>/dev/null | tail -n 1; }
sys_uid_min=$(defs SYS_UID_MIN); [[ "$sys_uid_min" =~ ^[0-9]+$ ]] || sys_uid_min=201
sys_uid_max=$(defs SYS_UID_MAX); [[ "$sys_uid_max" =~ ^[0-9]+$ ]] || sys_uid_max=999
# Both accounts are checked before either is made, so a refusal leaves
# nothing half done that the record below would miss.
for u in mxwaf mxwaf-gw; do
  if getent passwd "$u" >/dev/null; then
    # An account of that name made by someone else is not taken over unless
    # it is what this installer would have made: a system account that
    # cannot log in, alone in its own group.
    IFS=: read -r _ _ uid gid _ _ shell < <(getent passwd "$u")
    { [ "$uid" -ge "$sys_uid_min" ] && [ "$uid" -le "$sys_uid_max" ]; } || die "user $u exists and is not a system account (uid $uid)"
    case "$shell" in */nologin|*/false) ;; *) die "user $u exists and can log in ($shell)" ;; esac
    [ "$(getent group "$u" | cut -d: -f3)" = "$gid" ] || die "user $u exists without its own group $u"
    # Another name for the same uid is the same user to the kernel, and to
    # PostgreSQL's peer authentication; another account whose primary group
    # this is reads the service's key as a member would.
    others=$(getent passwd | awk -F: -v u="$u" -v id="$uid" -v g="$gid" '$1 != u && ($3 == id || $4 == g) {print $1}' | sort -u | tr '\n' ' ')
    [ -z "$others" ] || die "user $u shares its uid or group with: $others"
    gothers=$(getent group | awk -F: -v u="$u" -v g="$gid" '$1 != u && $3 == g {print $1}' | tr '\n' ' ')
    [ -z "$gothers" ] || die "group $u shares its gid with: $gothers"
    # A group password or administrator lets someone take the group with newgrp.
    if [ -r /etc/gshadow ]; then
      gpw= gadm= gmem=
      IFS=: read -r _ gpw gadm gmem < <(awk -F: -v u="$u" '$1 == u' /etc/gshadow) || true
      case "${gpw:-}" in ''|'!'*|'*') ;; *) die "group $u has a password in /etc/gshadow; remove it first" ;; esac
      [ -z "${gadm:-}${gmem:-}" ] || die "group $u has administrators or members in /etc/gshadow; remove them first"
    fi
  elif getent group "$u" >/dev/null; then
    die "group $u exists without user $u; remove it or make the user by hand"
  fi
  # Membership of the group is read access to the service's certificate
  # and key; nobody else is to have it.
  members=$(getent group "$u" | cut -d: -f4 || true)
  [ -z "$members" ] || die "group $u has members ($members); remove them first"
done
# The two services are kept apart by their uids (the event store's key is
# not the gateway's to read).
if getent passwd mxwaf >/dev/null && getent passwd mxwaf-gw >/dev/null; then
  [ "$(id -u mxwaf)" != "$(id -u mxwaf-gw)" ] || die "users mxwaf and mxwaf-gw have the same uid"
  [ "$(id -g mxwaf)" != "$(id -g mxwaf-gw)" ] || die "users mxwaf and mxwaf-gw have the same group"
fi
for u in mxwaf mxwaf-gw; do
  getent passwd "$u" >/dev/null && continue
  groupadd --system "$u"
  useradd --system --gid "$u" --no-create-home --home-dir /nonexistent --shell /sbin/nologin "$u"
  made_users="$made_users $u"
done
made_users=$(printf '%s\n' $made_users | sort -u | tr '\n' ' ')
made_users=${made_users% }
# Recorded at once: a run stopped further on must not leave accounts it
# made that --purge would then take for someone else's.
tmp=$(mktemp)
{ grep -v '^MXWAF_MADE_USERS=' "$SYSCONFIG" 2>/dev/null || true; echo "MXWAF_MADE_USERS=$made_users"; } >"$tmp"
install -m 0644 -o root -g root "$tmp" "$SYSCONFIG"
rm -f "$tmp"

# as USER CMD... runs a command as a service user: files in a directory a
# service owns are written with that service's rights, so that nothing it
# put there can make root write elsewhere.
as() { local u=$1; shift; runuser -u "$u" -- "$@"; }

# put_new USER FILE writes stdin to FILE as USER, mode 0600, unless FILE
# exists with something in it. Written beside and renamed into place, so
# an interrupted install leaves no empty file to be kept from then on.
put_new() {
  local u=$1 f=$2
  if as "$u" test -s "$f"; then
    cat >/dev/null
    return 0
  fi
  as "$u" sh -c 'umask 077; t=$(mktemp "$1.XXXXXXXX") && cat > "$t" && test -s "$t" && mv -fT "$t" "$1" || { rm -f "$t"; exit 1; }' sh "$f"
}

# --- programs --------------------------------------------------------------
step "programs: /opt/mxwaf/$VERSION"
install -d -m 0755 -o root -g root /opt/mxwaf
dest=/opt/mxwaf/$VERSION
if [ "$PKG" != "$dest" ]; then
  stage=$(mktemp -d /opt/mxwaf/.stage.XXXXXXXX)
  cp -R "$PKG"/. "$stage"/
  chown -R root:root "$stage"
  chmod -R u+rwX,go+rX,go-w "$stage"
  chmod 0755 "$stage"
  if [ -e "$dest" ]; then
    rm -rf -- "$dest.old"
    mv -T "$dest" "$dest.old"
  fi
  mv -T "$stage" "$dest"
  rm -rf -- "$dest.old"
fi
ln -sfn "$VERSION" /opt/mxwaf/.current.tmp
mv -T /opt/mxwaf/.current.tmp /opt/mxwaf/current
install -m 0755 "$dest/packaging/host/mxwaf-pki" /usr/local/sbin/mxwaf-pki

# --- directories -----------------------------------------------------------
step "directories"
install -d -m 0700 -o mxwaf -g mxwaf /etc/mxwaf /var/lib/mxwaf
for d in /etc/mxwaf/certs /etc/mxwaf/db /var/lib/mxwaf/history /var/lib/mxwaf/preflight /var/lib/mxwaf/geoip /var/lib/mxwaf/access-log; do
  as mxwaf mkdir -p -m 0700 "$d"
done

# --- host settings ---------------------------------------------------------
step "settings: $SYSCONFIG"
old() { [ -r "$SYSCONFIG" ] && sed -n "s/^$1=\\(.*\\)\$/\\1/p" "$SYSCONFIG" | tail -n 1; }
[ -n "$GATEWAY" ] || GATEWAY=$(old MXWAF_GATEWAY || true)
[ -n "$GATEWAY" ] || GATEWAY=main
[ -n "$CONSOLE" ] || CONSOLE=$(old MXWAF_CONSOLE_ADDRESS || true)
[ -n "$CONSOLE" ] || CONSOLE=127.0.0.1:9443
[[ "$GATEWAY" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$ ]] || die "--gateway is not a DNS name: $GATEWAY"
[[ "$CONSOLE" =~ ^(127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|\[::1\]):[0-9]{1,5}$ ]] || die "--console must be a loopback address and port; from elsewhere the console is reached through the gateway (--console-hosts)"
[ "$CONSOLE_HOSTS" != unset ] || CONSOLE_HOSTS=$(old MXWAF_CONSOLE_HOSTS || true)
# Exact names or addresses: no port, no wildcard.
host_re='([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*|[0-9.]+|\[[0-9a-f:.]+\])'
CONSOLE_HOSTS=$(printf '%s' "$CONSOLE_HOSTS" | tr 'A-Z' 'a-z' | tr -d ' ')
[ -z "$CONSOLE_HOSTS" ] || [[ "$CONSOLE_HOSTS" =~ ^$host_re(,$host_re)*$ ]] || die "--console-hosts takes names or addresses, comma-separated, without port or wildcard: $CONSOLE_HOSTS"
# The console trusts X-Forwarded-For only from this host's own gateway,
# and only when it is reached through it.
CONSOLE_PROXIES=""
[ -z "$CONSOLE_HOSTS" ] || CONSOLE_PROXIES=127.0.0.1/32
# Alerts: off until turned on here; destinations only on the host lists,
# which the console cannot widen.
ALERTING=$(old MXWAF_ALERTING || true)
[ -n "$ALERTING" ] || ALERTING=false
[[ "$ALERTING" =~ ^(true|false)$ ]] || die "MXWAF_ALERTING in $SYSCONFIG must be true or false"
ALERTING_HOSTS=$(old MXWAF_ALERTING_HOSTS || true)
[[ "$ALERTING_HOSTS" =~ ^[a-z0-9.*:,-]*$ ]] || die "MXWAF_ALERTING_HOSTS in $SYSCONFIG: host[:port] or *.domain[:port], comma-separated"
ALERTING_CIDRS=$(old MXWAF_ALERTING_CIDRS || true)
[[ "$ALERTING_CIDRS" =~ ^[0-9a-f.:/,]*$ ]] || die "MXWAF_ALERTING_CIDRS in $SYSCONFIG: address ranges, comma-separated"
mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
gw_mem=$(old MXWAF_GATEWAY_MEMORY || true)
[ -n "$gw_mem" ] || gw_mem=$((mem_kb * 1024 * 60 / 100))
[[ "$gw_mem" =~ ^[0-9]+$ ]] || die "MXWAF_GATEWAY_MEMORY in $SYSCONFIG is not a number of bytes"

# The rule set with its digests, as the gateway finds it. Computed on each
# install: it is the version's.
crs=/opt/mxwaf/current/share/crs
rules=""
for r in "$crs/crs-setup.conf" "$crs/mxwaf-setup.conf" "$crs/rules" "$crs/mxwaf-defaults.conf"; do
  [ -e "$r" ] || die "the package has no $r"
  d=$(/opt/mxwaf/current/bin/mxwaf-render -digest "$r")
  rules="$rules -rules $r=$d"
done

keep() { old "$1" || true; }
tmp=$(mktemp)
cat >"$tmp" <<EOF
# MXWAF host settings, read by the mxwaf-* units. install.sh keeps the
# values below when run again, except MXWAF_RULES, which is the installed
# version's.
MXWAF_GATEWAY=$GATEWAY
MXWAF_CONSOLE_ADDRESS=$CONSOLE
# Names the console answers to through this host's gateway (empty: this
# host only), and the gateway it trusts for the client's address.
MXWAF_CONSOLE_HOSTS=$CONSOLE_HOSTS
MXWAF_CONSOLE_PROXIES=$CONSOLE_PROXIES
# Alert notifications (set up in the console's settings): on or off, and
# where they may go. Hosts: host[:port] or *.domain[:port], port 443 when
# none, mail servers with their port. Private ranges a destination may
# resolve to (an alert gateway of your own); public addresses need none.
MXWAF_ALERTING=$ALERTING
MXWAF_ALERTING_HOSTS=$ALERTING_HOSTS
MXWAF_ALERTING_CIDRS=$ALERTING_CIDRS
# Users the installer made, removed by uninstall.sh --purge.
MXWAF_MADE_USERS=$made_users
# The gateway's memory limit in bytes (MemoryMax and the memory guard).
MXWAF_GATEWAY_MEMORY=$gw_mem
MXWAF_RULES=${rules# }
# Further flags, appended to each program's own.
MXWAF_CONTROLPLANE_EXTRA=$(keep MXWAF_CONTROLPLANE_EXTRA)
MXWAF_EVENTSTORE_EXTRA=$(keep MXWAF_EVENTSTORE_EXTRA)
MXWAF_EVENTS_EXTRA=$(keep MXWAF_EVENTS_EXTRA)
MXWAF_GATEWAY_EXTRA=$(keep MXWAF_GATEWAY_EXTRA)
EOF
install -m 0644 -o root -g root "$tmp" "$SYSCONFIG"
rm -f "$tmp"

# --- certificates ----------------------------------------------------------
step "internal certificates"
MXWAF_HOST_ENV=$SYSCONFIG /usr/local/sbin/mxwaf-pki init

# --- secrets and sample configuration ---------------------------------------
step "configuration"
openssl rand -hex 32 | put_new mxwaf /etc/mxwaf/api-token
# The first administrator's password, to be changed at first sign-in.
openssl rand -base64 18 | tr -d '\n' | put_new mxwaf /etc/mxwaf/admin-password
# The key two-step verification secrets are sealed with: kept across
# upgrades; lost, accounts using it sign in again only after a reset.
openssl rand -base64 32 | put_new mxwaf /etc/mxwaf/totp.key
# The key the traffic statistics hash visitors' addresses with: kept across
# upgrades, so that counts of distinct visitors carry on.
openssl rand -base64 16 | put_new mxwaf /etc/mxwaf/traffic.key
put_new mxwaf /etc/mxwaf/mxwaf.json <"$dest/packaging/host/examples/mxwaf.json"

# --- region database -------------------------------------------------------
# The package's DB-IP Lite database, when there is none or the one in place
# came from an older package; one downloaded or uploaded in the console is
# kept. Without it regions show as unknown, nothing else stops.
step "region database"
as mxwaf "$dest/bin/mxwaf-controlplane-file" geoip -dir /var/lib/mxwaf/geoip bundle "$dest/share/geoip/dbip-country-lite.mmdb" ||
  echo "    warning: the region database was not put in place; regions show as unknown until one is downloaded or uploaded in the console"

# --- PostgreSQL ------------------------------------------------------------
pg_ready() { runuser -u postgres -- psql -X -q -At -c 'select 1' >/dev/null 2>&1; }
if [ "$POSTGRES" = yes ]; then
  step "PostgreSQL"
  command -v dnf >/dev/null || die "only dnf systems (Rocky/RHEL 9) get PostgreSQL installed; use --no-postgres and a database of your own"
  if ! rpm -q postgresql-server >/dev/null 2>&1; then
    dnf -y -q install postgresql-server postgresql
  fi
  pgdata=/var/lib/pgsql/data
  # Set before initdb and cleared once the access rules are written, so a
  # run cut short between the two still treats the cluster as its own. It
  # names that cluster (PG_VERSION's device and inode): a cluster put in
  # its place afterwards, by hand or for something else, is not taken for
  # the one made here.
  pending=/etc/sysconfig/.mxwaf-pg-pending
  cluster_id() { stat -c '%d:%i' "$pgdata/PG_VERSION" 2>/dev/null; }
  fresh=no
  if [ ! -s "$pgdata/PG_VERSION" ]; then
    : >"$pending"
    postgresql-setup --initdb >/dev/null
    cluster_id >"$pending"
  fi
  if [ -e "$pending" ]; then
    mark=$(cat "$pending")
    if [ -n "$mark" ] && [ "$mark" = "$(cluster_id)" ]; then
      fresh=yes
    elif [ -z "$mark" ] && [ -s "$pgdata/PG_VERSION" ] && ! [ "$pending" -nt "$pgdata/PG_VERSION" ]; then
      # Cut short between initdb and recording it: the cluster is newer
      # than the marker, so it is the one initdb made.
      cluster_id >"$pending"
      fresh=yes
    else
      echo "    the cluster is not the one this installer made earlier; its access rules are left alone"
      rm -f "$pending"
    fi
  fi
  if [ "$fresh" = yes ]; then
    # A cluster made here serves this host's processes only: the unix
    # socket, no TCP, passwords checked with SCRAM. Written as postgres,
    # whose directory it is, so a link put there cannot make root write
    # elsewhere.
    pg() { runuser -u postgres -- "$@"; }
    pg test -e "$pgdata/pg_hba.conf.orig" || pg cp -p "$pgdata/pg_hba.conf" "$pgdata/pg_hba.conf.orig"
    pg tee "$pgdata/pg_hba.conf" >/dev/null <<'EOF'
# Made by the MXWAF installer: local connections only.
local   all     postgres                                peer
local   mxwaf   mxwaf_store,mxwaf_reader,mxwaf_ui       scram-sha-256
EOF
    pg grep -q '^# MXWAF: unix socket only' "$pgdata/postgresql.conf" || pg tee -a "$pgdata/postgresql.conf" >/dev/null <<'EOF'

# MXWAF: unix socket only, SCRAM passwords.
listen_addresses = ''
password_encryption = 'scram-sha-256'
EOF
    pg chmod 0600 "$pgdata/pg_hba.conf" "$pgdata/postgresql.conf"
    rm -f "$pending"
  else
    echo "    PostgreSQL was set up before: its access rules are left as they are."
    echo "    The three roles connect over the unix socket to database mxwaf with passwords;"
    echo "    pg_hba.conf must allow: local mxwaf mxwaf_store,mxwaf_reader,mxwaf_ui scram-sha-256"
  fi
  systemctl enable --now postgresql.service >/dev/null
  for _ in $(seq 30); do pg_ready && break; sleep 1; done
  pg_ready || die "PostgreSQL did not come up"
  echo "    $(runuser -u postgres -- psql -X -At -c 'show server_version')"

  sql() { runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "$@"; }
  if [ "$(sql -At -c "select 1 from pg_database where datname = 'mxwaf'")" != 1 ]; then
    sql -c 'CREATE DATABASE mxwaf'
  fi
  # One password per role, made once. Hex: nothing in it needs quoting in
  # SQL or in a connection string. The SQL goes on stdin, never in argv.
  for role in store reader ui; do
    dsn=/etc/mxwaf/db/$role.dsn
    if as mxwaf test -s "$dsn"; then continue; fi
    pw=$(openssl rand -hex 24)
    # Kept out of the server's log, and hashed with SCRAM whatever the
    # cluster's default (md5 on PostgreSQL 13), as pg_hba.conf expects.
    verb=CREATE
    [ "$(sql -At -c "select 1 from pg_roles where rolname = 'mxwaf_$role'")" = 1 ] && verb=ALTER
    printf "SET log_statement = 'none'; SET log_min_duration_statement = -1; SET password_encryption = 'scram-sha-256';\n%s ROLE mxwaf_%s %sPASSWORD '%s';\n" \
      "$verb" "$role" "$([ "$verb" = CREATE ] && echo 'LOGIN ')" "$pw" | sql
    printf 'host=/var/run/postgresql dbname=mxwaf user=mxwaf_%s password=%s sslmode=disable\n' "$role" "$pw" | put_new mxwaf "$dsn"
    unset pw
  done
  # As the chart does: the store's role writes the events, the reader's
  # reads them, the console's accounts sit in a schema of their own.
  sql -d mxwaf <<'EOF'
-- Nobody else connects, and nobody makes objects in public but the store
-- (CVE-2018-1058).
REVOKE ALL ON DATABASE mxwaf FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE mxwaf TO mxwaf_reader, mxwaf_ui;
GRANT ALL ON DATABASE mxwaf TO mxwaf_store;
GRANT ALL ON SCHEMA public TO mxwaf_store;
GRANT USAGE ON SCHEMA public TO mxwaf_reader;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'mxwaf_ui') THEN
    CREATE SCHEMA mxwaf_ui AUTHORIZATION mxwaf_ui;
  END IF;
END $$;
EOF
else
  for role in store reader ui; do
    as mxwaf test -s "/etc/mxwaf/db/$role.dsn" || echo "    note: /etc/mxwaf/db/$role.dsn is missing; the services need it before they start"
  done
fi

# --- units -----------------------------------------------------------------
step "systemd units"
for u in mxwaf-controlplane.service mxwaf-eventstore.service mxwaf-events.service mxwaf-gateway.service mxwaf-pki-renew.service mxwaf-pki-renew.timer; do
  install -m 0644 -o root -g root "$dest/packaging/host/systemd/$u" "/etc/systemd/system/$u"
done
install -d -m 0755 /etc/systemd/system/mxwaf-gateway.service.d
cat >/etc/systemd/system/mxwaf-gateway.service.d/memory.conf <<EOF
# Written by install.sh from MXWAF_GATEWAY_MEMORY in $SYSCONFIG.
[Service]
MemoryMax=$gw_mem
EOF
systemctl daemon-reload
systemctl enable mxwaf-controlplane mxwaf-eventstore mxwaf-events mxwaf-gateway >/dev/null
systemctl enable --now mxwaf-pki-renew.timer >/dev/null

if [ "$START" = yes ]; then
  # In this order, as for an upgrade: what the gateway reaches comes first.
  step "starting"
  for u in mxwaf-controlplane mxwaf-eventstore mxwaf-events mxwaf-gateway; do
    systemctl restart "$u"
  done
  sleep 2
  failed=""
  for u in mxwaf-controlplane mxwaf-eventstore mxwaf-events mxwaf-gateway; do
    systemctl is-active --quiet "$u" || failed="$failed $u"
  done
  [ -z "$failed" ] || die "not running:$failed (journalctl -u <unit>)"
fi

cat <<EOF

MXWAF $VERSION is installed.
  configuration     /etc/mxwaf/mxwaf.json  (the sample answers on port 80 and forwards nothing)
  console           https://$CONSOLE  (from elsewhere: ssh -L, or a route through the gateway, see the README)
  first sign-in     the password in /etc/mxwaf/admin-password, to be changed at once
  certificates      mxwaf-pki status
EOF
