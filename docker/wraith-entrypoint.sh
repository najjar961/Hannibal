#!/bin/sh
# Egress firewall for a containerized wraith.
#
# Runs as root (NET_ADMIN) ONLY to install netfilter rules, then drops to an
# unprivileged user to run the actual tool. The policy is default-deny: the
# container may reach the authorized scope and nothing else. This is the
# enforcement that makes "a hijacked wraith can't leave scope" true at the
# kernel level, independent of the in-process scope guard.
#
# HANNIBAL_SCOPE is a space-separated list of IPs/CIDRs/hostnames (the same
# scope the guard was built from), passed in by hannibal/sandbox.py.
set -eu

if [ -z "${HANNIBAL_SCOPE:-}" ]; then
  echo "wraith-entrypoint: HANNIBAL_SCOPE is empty — refusing to run" >&2
  exit 97
fi

ipt() { iptables "$@"; }

# 1. default-deny on OUTPUT (and forward); allow replies to what we initiated
ipt -P OUTPUT DROP
ipt -P FORWARD DROP
ipt -A OUTPUT -o lo -j ACCEPT
ipt -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 2. DNS only, and only to the resolver(s) this container was given, so in-scope
#    hostnames resolve without opening general egress
for ns in $(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null); do
  ipt -A OUTPUT -p udp -d "$ns" --dport 53 -j ACCEPT
  ipt -A OUTPUT -p tcp -d "$ns" --dport 53 -j ACCEPT
done

# 3. the authorized scope — IPs/CIDRs allowed directly, hostnames resolved now
for entry in $HANNIBAL_SCOPE; do
  case "$entry" in
    *[!0-9./]*)
      # contains a non-IP character -> treat as a hostname and resolve it
      for ip in $(getent ahostsv4 "$entry" 2>/dev/null | awk '{print $1}' | sort -u); do
        ipt -A OUTPUT -d "$ip" -j ACCEPT
      done
      ;;
    *)
      ipt -A OUTPUT -d "$entry" -j ACCEPT
      ;;
  esac
done

# 4. anything else is already dropped by the policy. Drop privileges and run the
#    tool as nobody (uid 65534) — it cannot change the rules it now lives under.
if command -v setpriv >/dev/null 2>&1; then
  exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs "$@"
fi
exec su -s /bin/sh -c 'exec "$0" "$@"' nobody -- "$@"
