#!/bin/sh
# install-browser-relay.sh - run the browser relay for the person who holds the
# ticket.
#
# A browser on Windows has no way to the ticket: it takes a Negotiate token from
# Windows alone, and this kit keeps the ticket in WSL. The browser relay is the
# bridge's --browser-listen, a loopback port that the browsers of one Windows
# account use as their proxy for the realm's https addresses. This script is
# the half of its set-up that happens where the ticket is. setup.ps1 does the
# Windows half and calls this one.
#
# Per-user and unprivileged, like install-anchor.sh and for the same reason: a
# systemd --user service belongs to a login session, and the ticket the relay
# reads is that person's. Never run it as root.
#
#   install-browser-relay.sh --port PORT --domain DOMAIN --client-cert FILE|-
#   install-browser-relay.sh --status
#   install-browser-relay.sh --start
#   install-browser-relay.sh --stop
#   install-browser-relay.sh --uninstall
#
# The first form makes the relay's certificates, or keeps the ones there while
# they are good, takes in the one browser certificate the relay will serve,
# writes the unit and starts it. It is idempotent: a re-run replaces the unit in
# place and restarts the relay. For its caller it prints
#     INIT={...}     what `mcp-krb-bridge --browser-init` reported, as JSON
#     UNIT=active    the relay is running and its port answers
# and when the relay is not running at the end it prints UNIT=down, says why on
# stderr and exits non-zero.
#
# --status tells the same caller what is here before it changes anything:
#     UNIT=absent | UNIT=active | UNIT=inactive
#     PORT=<n>       the port the unit listens on, when there is a unit
# so a re-run keeps the port the browsers were already given.
#
# --start is for a wrapper around kinit to call on every ticket. It starts a
# relay that was set up and has stopped, says when its certificates are close
# to their end, and is silent otherwise. Where no relay was set up it does
# nothing.
#
# --stop takes the relay out of service and keeps its certificates: the unit is
# stopped and removed, so no port stays open and --start has nothing to start.
# It is what a set-up that failed on the Windows side leaves behind, and the
# next set-up starts from it.
#
# --uninstall is the inverse of the first form and needs none of its arguments:
# --stop, and the certificates as well.
set -eu

UNIT="mcp-krb-browser-relay.service"
ME="install-browser-relay.sh"

PORT=""; DOMAIN=""; CLIENT=""; MODE=install
while [ $# -gt 0 ]; do
    case "$1" in
        # Explicit arity checks: under `set -u` a bare flag at the end of the
        # line would die with "$2: unbound variable" instead of a usage hint.
        --port)
            [ $# -ge 2 ] || { echo "$ME: --port needs a value" >&2; exit 2; }
            PORT="$2"; shift 2 ;;
        --domain)
            [ $# -ge 2 ] || { echo "$ME: --domain needs a value" >&2; exit 2; }
            DOMAIN="$2"; shift 2 ;;
        --client-cert)
            [ $# -ge 2 ] || { echo "$ME: --client-cert needs a file, or - for standard input" >&2; exit 2; }
            CLIENT="$2"; shift 2 ;;
        --status)    MODE=status; shift ;;
        --start)     MODE=start; shift ;;
        --stop)      MODE=stop; shift ;;
        --uninstall) MODE=uninstall; shift ;;
        -h|--help)
            echo "usage: $ME --port PORT --domain DOMAIN --client-cert FILE|-"
            echo "       $ME --status | --start | --stop | --uninstall"
            exit 0 ;;
        *) echo "$ME: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ "$(id -u)" = 0 ]; then
    echo "$ME: refusing to run as root. The relay is a per-user service that" >&2
    echo "  reads your ticket; run it as yourself." >&2
    exit 2
fi
[ -n "${HOME:-}" ] || { echo "$ME: HOME is not set." >&2; exit 2; }

UD="$HOME/.config/systemd/user"
# Where the bridge keeps the relay's certificates when it is not told otherwise.
DIR="$HOME/.config/mcp-krb/browser-relay"

# A session that was not opened by a login can lack the variable systemctl
# finds the user manager by, while the manager itself is running.
if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$(id -u)" ]; then
    XDG_RUNTIME_DIR="/run/user/$(id -u)"; export XDG_RUNTIME_DIR
fi

if [ "$MODE" = status ]; then
    [ -f "$UD/$UNIT" ] || { echo "UNIT=absent"; exit 0; }
    # The port is read from the unit and kept nowhere else, so what is reported
    # is what the relay was really started with.
    _p="$(sed -n 's/^ExecStart=.* --browser-listen \([0-9][0-9]*\) .*$/\1/p' "$UD/$UNIT" | head -n 1)"
    [ -z "$_p" ] || echo "PORT=$_p"
    if systemctl --user is-active --quiet "$UNIT" 2>/dev/null; then
        echo "UNIT=active"
    else
        echo "UNIT=inactive"
    fi
    exit 0
fi

if [ "$MODE" = stop ] || [ "$MODE" = uninstall ]; then
    systemctl --user disable --now "$UNIT" 2>/dev/null || true
    rm -f "$UD/$UNIT"
    systemctl --user daemon-reload 2>/dev/null || true
    [ "$MODE" = uninstall ] || exit 0
    # By name, and never the directory wholesale: only what the bridge puts
    # there is this kit's to remove. ca.key goes with the rest, so nothing that
    # could still sign for a realm name outlives the relay.
    for _f in ca.key ca.crt root.crt realm client.crt \
              ca.key.new ca.crt.new root.crt.new realm.new; do
        rm -f "$DIR/$_f"
    done
    if [ -d "$DIR" ] && ! rmdir "$DIR" 2>/dev/null; then
        echo "browser relay: $DIR holds files that are not the relay's and was left in place." >&2
    fi
    rmdir "$HOME/.config/mcp-krb" 2>/dev/null || :
    echo "browser relay: removed the unit and the relay's certificates."
    exit 0
fi

if [ "$MODE" = start ]; then
    # Called on every ticket, so it says something only when there is something
    # to do about it, and it never fails its caller.
    [ -f "$UD/$UNIT" ] || exit 0
    if ! systemctl --user is-active --quiet "$UNIT" 2>/dev/null; then
        # A unit that failed five times in a row stays down until it is reset.
        systemctl --user reset-failed "$UNIT" 2>/dev/null || :
        systemctl --user start "$UNIT" 2>/dev/null \
            || echo "browser relay: it is not running and could not be started. See: journalctl --user -u $UNIT" >&2
    fi
    if [ -f "$DIR/ca.crt" ] && command -v openssl >/dev/null 2>&1 \
            && ! openssl x509 -in "$DIR/ca.crt" -noout -checkend 2592000 >/dev/null 2>&1; then
        echo "browser relay: its certificates end within 30 days. Run the kit's installer again; it makes new ones." >&2
    fi
    exit 0
fi

# --- set-up -------------------------------------------------------------------

# The port goes into a unit file and the domain into a certificate and a command
# line, so both are checked for shape here and nowhere quoted later.
case "$PORT" in
    ''|*[!0-9]*) echo "$ME: --port must be a number (got '$PORT')." >&2; exit 2 ;;
esac
if [ "${#PORT}" -gt 5 ] || [ "$PORT" -lt 1024 ] || [ "$PORT" -gt 65535 ]; then
    echo "$ME: --port must be between 1024 and 65535 (got $PORT)." >&2; exit 2
fi
DOMAIN="$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z')"
if ! printf '%s\n' "$DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
    echo "$ME: --domain must be the realm's DNS domain, e.g. example.internal (got '$DOMAIN')." >&2
    exit 2
fi
[ -n "$CLIENT" ] || {
    echo "$ME: --client-cert is required: the relay serves the one browser certificate" >&2
    echo "  it is given, and nobody without one." >&2; exit 2; }
if [ "$CLIENT" != - ] && [ ! -r "$CLIENT" ]; then
    echo "$ME: cannot read the certificate at $CLIENT." >&2; exit 2
fi

[ "$(uname -s)" = Linux ] || {
    echo "$ME: the relay is set up on Linux only, which is where WSL holds the ticket." >&2
    exit 2; }

# The bridge this serves with is the one beside this script, so the two are
# always of one kit.
APPDIR="$(cd "$(dirname "$0")" && pwd)"
[ -f "$APPDIR/mcp-krb-bridge.py" ] || {
    echo "$ME: no bridge beside this script in $APPDIR." >&2
    echo "  Install the bridge first (install-bridge.sh / setup)." >&2; exit 2; }
# An absolute path, because a unit's ExecStart is not resolved through this
# shell's PATH.
if [ -x "$APPDIR/venv/bin/python3" ]; then PY="$APPDIR/venv/bin/python3"; else PY="$(command -v python3 || true)"; fi
[ -n "$PY" ] || { echo "$ME: python3 is not installed." >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || {
    echo "$ME: the openssl command is not installed, and the relay makes its certificates with it." >&2
    exit 2; }

# How many seconds the user manager, and then the relay, are given to come up.
WAIT="${MCP_KRB_RELAY_WAIT:-15}"
case "$WAIT" in ''|*[!0-9]*) WAIT=15 ;; esac

# The user manager can still be coming up when this is the first thing a new
# session runs, so it is given a moment before it is called missing.
_n=0
until systemctl --user show-environment >/dev/null 2>&1; do
    _n=$((_n + 1))
    if [ "$_n" -ge "$WAIT" ]; then
        echo "$ME: no systemd user manager answers in this session, and the relay runs as" >&2
        echo "  one of its services. In WSL, set systemd=true under [boot] in /etc/wsl.conf," >&2
        echo "  run 'wsl --shutdown' from Windows, then run the installer again." >&2
        exit 3
    fi
    sleep 1
done

# The certificates: made when missing, wrong for this domain or near their end,
# kept otherwise. The browser's certificate is stored on every run, so what the
# relay serves is always the one its caller holds now.
INIT="$("$PY" "$APPDIR/mcp-krb-bridge.py" --browser-init --allow-host-suffix ".$DOMAIN" \
            --browser-client "$CLIENT")" || {
    echo "$ME: the relay's certificates could not be made (the reason is above)." >&2
    exit 3; }
printf 'INIT=%s\n' "$INIT"

# Written beside its final name and moved into place, so systemd never reads
# half a unit. The sandboxing lines are the ones a user manager can apply
# without privileges of its own: the relay needs this account's files and the
# network, and nothing else.
mkdir -p "$UD"
_t="$(mktemp "$UD/.mcp-krb-browser-relay.XXXXXX")"
cat > "$_t" <<UNITFILE
[Unit]
Description=mcp-krb browser relay: Kerberos sign-in for this account's browsers
Documentation=https://github.com/overpassconnect/mcp-krb-server
After=default.target

[Service]
Type=simple
ExecStart="$PY" "$APPDIR/mcp-krb-bridge.py" --browser-listen $PORT --allow-host-suffix .$DOMAIN
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
UMask=0077

[Install]
WantedBy=default.target
UNITFILE
mv -f "$_t" "$UD/$UNIT"

systemctl --user daemon-reload
systemctl --user enable "$UNIT" >/dev/null 2>&1 || {
    echo "$ME: could not enable $UNIT." >&2; exit 3; }
systemctl --user reset-failed "$UNIT" 2>/dev/null || :
# Restarted and not merely started: a relay that is already running holds the
# certificates and the port it was started with.
systemctl --user restart "$UNIT" || {
    echo "$ME: could not start $UNIT." >&2; exit 3; }

answers() {
    "$PY" -c 'import socket, sys
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()' "$PORT" 2>/dev/null
}
main_pid() { systemctl --user show -p MainPID --value "$UNIT" 2>/dev/null || true; }

# Up means: the unit is active, its port answers, and a second later it is still
# the same process. A relay that cannot have its port exits at once and is
# started again every two seconds, so for an instant it looks active each time;
# and a port that answers proves nothing while somebody else may be holding it.
_n=0; _up=0
while [ "$_n" -lt "$WAIT" ]; do
    if systemctl --user is-active --quiet "$UNIT" 2>/dev/null && answers; then
        _pid="$(main_pid)"
        sleep 1
        if [ -n "$_pid" ] && [ "$_pid" != 0 ] && [ "$(main_pid)" = "$_pid" ] \
                && systemctl --user is-active --quiet "$UNIT" 2>/dev/null; then
            _up=1; break
        fi
    else
        sleep 1
    fi
    _n=$((_n + 1))
done
if [ "$_up" != 1 ]; then
    echo "UNIT=down"
    echo "$ME: the relay did not stay up on port $PORT. Its last lines:" >&2
    journalctl --user -u "$UNIT" -n 12 --no-pager -o cat >&2 2>/dev/null || :
    exit 4
fi
echo "UNIT=active"
