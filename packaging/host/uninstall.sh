#!/usr/bin/env bash
# 主机版卸载：停服务、删程序；配置、证书与数据默认保留。
# Uninstalls the host edition: stops the services and removes the programs.
# Configuration, certificates and data stay unless --purge is given.
#
#   uninstall.sh            stop and remove the programs and units
#   uninstall.sh --purge    also delete /etc/mxwaf, /etc/mxwaf-pki, /var/lib/mxwaf,
#                           the mxwaf database and its roles, and the users the
#                           installer made;
#                           asks for confirmation unless --yes is given too
set -euo pipefail

PURGE=no
YES=no
for a in "$@"; do
  case "$a" in
    --purge) PURGE=yes ;;
    --yes) YES=yes ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "uninstall: run as root" >&2; exit 1; }
# Commands run as postgres start where we are; one it cannot enter complains.
cd /

if [ "$PURGE" = yes ] && [ "$YES" != yes ]; then
  echo "--purge deletes the configuration, the certificates and keys (the traffic"
  echo "statistics' key with them), the history, the region database,"
  echo "the mxwaf database with every event and account, and the users mxwaf and mxwaf-gw."
  echo "This cannot be undone."
  read -r -p "Type purge to go on: " answer
  [ "$answer" = purge ] || { echo "nothing done"; exit 1; }
fi

# Read before /etc/sysconfig/mxwaf goes: users that existed before the
# installer ran are left alone.
MADE_USERS=$( [ -r /etc/sysconfig/mxwaf ] && sed -n 's/^MXWAF_MADE_USERS=\([a-z -]*\)$/\1/p' /etc/sysconfig/mxwaf | tail -n 1 || true)

systemctl disable --now mxwaf-pki-renew.timer >/dev/null 2>&1 || true
rm -f /etc/systemd/system/mxwaf-pki-renew.timer /etc/systemd/system/mxwaf-pki-renew.service
UNITS="mxwaf-gateway mxwaf-events mxwaf-eventstore mxwaf-controlplane"
echo "==> stopping"
for u in $UNITS; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
for u in $UNITS; do
  rm -f "/etc/systemd/system/$u.service"
done
rm -rf /etc/systemd/system/mxwaf-gateway.service.d
systemctl daemon-reload

echo "==> programs"
rm -rf /opt/mxwaf
rm -f /usr/local/sbin/mxwaf-pki

if [ "$PURGE" = yes ]; then
  echo "==> configuration and data"
  if command -v psql >/dev/null && systemctl is-active --quiet postgresql; then
    runuser -u postgres -- psql -X -q -c 'DROP DATABASE IF EXISTS mxwaf' || true
    for r in mxwaf_store mxwaf_reader mxwaf_ui; do
      runuser -u postgres -- psql -X -q -c "DROP ROLE IF EXISTS $r" || true
    done
  else
    echo "    PostgreSQL is not running here: the database mxwaf and the roles"
    echo "    mxwaf_store, mxwaf_reader and mxwaf_ui were NOT dropped; drop them by hand."
  fi
  rm -rf /etc/mxwaf /etc/mxwaf-pki /var/lib/mxwaf /etc/sysconfig/mxwaf /etc/sysconfig/.mxwaf-pg-pending
  for u in mxwaf-gw mxwaf; do
    case " $MADE_USERS " in
      *" $u "*)
        if getent passwd "$u" >/dev/null; then userdel "$u"; fi
        if getent group "$u" >/dev/null; then groupdel "$u"; fi
        ;;
      *) getent passwd "$u" >/dev/null && echo "    user $u was there before MXWAF; left in place" ;;
    esac
  done
  echo "PostgreSQL itself is left installed."
else
  echo "Kept: /etc/mxwaf, /etc/mxwaf-pki, /var/lib/mxwaf, /etc/sysconfig/mxwaf, the mxwaf database, the users."
fi
