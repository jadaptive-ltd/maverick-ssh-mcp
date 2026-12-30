#!/bin/sh

set -eu
umask 077

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/managed-secrets-openssh.XXXXXX")
sshd_pid=

cleanup()
{
    trap - EXIT HUP INT TERM
    if [ -n "$sshd_pid" ]; then
        kill "$sshd_pid" 2>/dev/null || true
        wait "$sshd_pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'cleanup; exit 1' HUP INT TERM

fail()
{
    printf 'managed-secrets OpenSSH test: %s\n' "$*" >&2
    exit 1
}

for command in ssh-keygen ssh-keyscan; do
    command -v "$command" >/dev/null 2>&1 || fail "$command is required"
done

sshd=
for candidate in /usr/sbin/sshd /usr/local/sbin/sshd "$(command -v sshd 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
        sshd=$candidate
        break
    fi
done
[ -n "$sshd" ] || fail "sshd is required"

uid=$(id -u)
[ "$uid" -ne 0 ] || fail "run as an unprivileged user"
username=$(id -un)
case "$username" in
    *[!A-Za-z0-9._-]*|'') fail "the current username is not safe for AllowUsers" ;;
esac

host_key=$work/host_ed25519
client_key=$work/client_ed25519
authorized_keys=$work/authorized_keys
known_hosts=$work/known_hosts
config=$work/sshd_config
sshd_log=$work/sshd.log

ssh-keygen -q -t ed25519 -N '' -f "$host_key"
ssh-keygen -q -t ed25519 -N '' -f "$client_key"
cp "$client_key.pub" "$authorized_keys"
chmod 700 "$work"
chmod 600 "$host_key" "$client_key" "$authorized_keys"

random=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
port=$((40000 + random % 20000))
host_public=$(awk '{ print $1 " " $2 }' "$host_key.pub")
printf '[127.0.0.1]:%s %s\n' "$port" "$host_public" >"$known_hosts"
chmod 600 "$known_hosts"

cat >"$config" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $host_key
HostKeyAlgorithms ssh-ed25519
PidFile $work/sshd.pid
AuthorizedKeysFile $authorized_keys
StrictModes yes
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
UsePAM no
AllowUsers $username
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
GatewayPorts no
PermitUserEnvironment no
PrintMotd no
PrintLastLog no
UseDNS no
Subsystem sftp internal-sftp
LogLevel VERBOSE
EOF
chmod 600 "$config"

"$sshd" -t -f "$config"
"$sshd" -D -e -f "$config" >"$sshd_log" 2>&1 &
sshd_pid=$!

attempt=0
while [ "$attempt" -lt 100 ]; do
    kill -0 "$sshd_pid" 2>/dev/null || {
        cat "$sshd_log" >&2
        fail "sshd exited before becoming ready"
    }
    if ssh-keyscan -t ed25519 -p "$port" 127.0.0.1 >/dev/null 2>&1; then
        break
    fi
    attempt=$((attempt + 1))
    sleep 1
done
[ "$attempt" -lt 100 ] || {
    cat "$sshd_log" >&2
    fail "sshd did not become ready"
}

cd "$repo"
MAVERICK_MANAGED_SECRETS_OPENSSH=1 \
MAVERICK_MANAGED_SECRETS_OPENSSH_PORT=$port \
MAVERICK_MANAGED_SECRETS_OPENSSH_USER=$username \
MAVERICK_MANAGED_SECRETS_OPENSSH_IDENTITY=$client_key \
MAVERICK_MANAGED_SECRETS_OPENSSH_KNOWN_HOSTS=$known_hosts \
MAVERICK_INPUT_POLICY=user-approved \
MAVERICK_INPUT_OUTPUT=redact \
    mvn -Dtest=ManagedSecretsOpenSshTest test
