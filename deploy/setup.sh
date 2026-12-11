#!/usr/bin/env bash
# Sets up Ortam on this server from a release directory (deploy/build-release.sh makes one).
# Run as root on Ubuntu 24.04 x86-64. The steps: docs/operations/install.md.
#
#   setup.sh control --address <name or IPv4 address> [--internal-address <IPv4 address>]
#                    --s3-endpoint https://<host> --s3-region <region>
#                    --s3-bucket <bucket> --backup-bucket <bucket> --s3-credentials-file <file>
#                    [--build-images | --artifacts-url <URL>]
#   setup.sh node --control <Control's IPv4 address> --token-file <file>
#   setup.sh upgrade
#
# --address is what users reach the API at. --internal-address is this machine's address that the
# servers reach Control at, the one each gives as --control: Control's internal listener is put on
# it alone. On a machine with more than one IPv4 address it must be given: 0.0.0.0 puts the
# listener on every address, for servers that reach Control through NAT. Give --control as an IPv4 address: each server keeps
# its Sandboxes away from Control's internal port at that address, which is certain only for an
# IPv4 address (docs/operations/expose-control.md). A node's RPC listener is put on the address it
# is enrolled at (node-token --rpc-addr) when that is one of the server's IPv4 addresses.
#
# Control's base image and kernel are downloaded from where deploy/artifacts/url says and
# checked against the hashes in deploy/artifacts/. --artifacts-url downloads them from another
# place, to try a release candidate; --build-images builds them on this machine instead.
#
# --s3-bucket holds the Sandboxes' data and --backup-bucket, another bucket at the same endpoint that
# the same keys reach, the database backups: a full Sandbox bucket then stops no backup.
#
# Safe to run again, with or without the options: every step looks at what is there first.
# It never replaces a key or a secret file, never changes a setting it recorded, and never
# replaces a file of another release on a machine where something is set up (it refuses instead):
# that is `upgrade`'s, which puts this release's files in place on the whole machine, Control's
# then the node's, and restarts their services in order (docs/operations/upgrade.md). Upgrade
# also puts a node's RPC listener that is on every address on the address it is enrolled at.
set -euo pipefail
shopt -s inherit_errexit
# `&` in the replacement of ${var//pattern/replacement} is literal, as in a template.
shopt -u patsub_replacement 2>/dev/null || true

HERE=$(cd "$(dirname "$0")" && pwd)
RELEASE=$(dirname "$HERE")
# The paths, the requirements and every check: one definition, shared with ortam-doctor.
# shellcheck source=deploy/doctor.sh
. "$HERE/doctor.sh"

API_PORT=8443
INTERNAL_PORT=8081
NODE_PORT=9101
SSH_PORT=2222
SBIN=/usr/local/sbin
# The token a node joins with, while setup holds it, and setup's PostgreSQL settings.
JOIN_TOKEN=/var/lib/ortam/join.token
PG_ORTAM_CONF=/etc/postgresql/$PG_VERSION/main/conf.d/ortam.conf
PG_DATA=/var/lib/postgresql/$PG_VERSION/main
API_CA=$ETC/api-ca.crt
API_KEY=$CONTROL_SECRETS/api.key
OPERATOR_KEY=$ETC/operator.key
IMAGE_OUT=/var/cache/ortam-images/out
# The pinned manifests, where ortam-control may read them, apart from the image builds' outputs.
PINNED=/var/cache/ortam-images/pinned
ARTIFACTS=$HERE/artifacts
CONTROL_PACKAGES=("postgresql-$PG_VERSION" pgbackrest jq openssl curl ca-certificates)
# The node's programs of the release, which setup installs in /usr/local/bin with ortam-control
# and the ortam CLI on every machine (each_file). ortam-node delivers the ortam-guest next to it
# to every VM it starts (ADR 0022); ortam-resume ends the holds of a node that died with a disk
# suspended (ADR 0025, point 6).
NODE_PROGRAMS=(ortam-node ortam-resume ortam-guest ortam-ssh)
# The units of each, from deploy/systemd, and the drop-in for the node's VM units.
CONTROL_UNITS=(ortam-control.service ortam-backup@.service ortam-backup-full.timer)
NODE_UNITS=(ortam-resume@.service ortam-node.service ortam-ssh.service ortam-vm.slice ortam-vm-.service.d/shutdown.conf)
# What images/build-base.sh and images/build-kernel.sh need, with --build-images only.
IMAGE_BUILD_PACKAGES=(build-essential pkg-config debootstrap zstd python3 kmod)

usage() {
    sed -n '2,32s/^# \{0,1\}//p' "$0"
    exit 2
}
die() { echo "setup: $*" >&2; exit 1; }
step() { echo "== $*"; }

# One setup at a time on a machine. The lock is in /run, which only root may write to.
lock() {
    exec 9>/run/ortam-setup.lock
    flock -n 9 || die "another setup runs on this machine"
    remove_stale_temps
}

preflight() {
    [ "$(id -u)" = 0 ] || die "run as root"
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || die "Ubuntu 24.04 is required (found $PRETTY_NAME)"
    [ "$(uname -m)" = x86_64 ] || die "x86-64 is required (found $(uname -m))"
    [ -f "$RELEASE/VERSION" ] && [ -d "$RELEASE/bin" ] ||
        die "$RELEASE is not a release directory (no VERSION, no bin/): run setup from an unpacked release, see docs/operations/install.md"
}

# A host name or an IPv4 address: what users and servers use to reach this machine.
valid_address() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; }
is_ipv4() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
# Whether <address> is an IPv4 address of this machine, which a listener can be put on; not one
# of a Sandbox's interface (otap<n>), which goes with its VM.
on_this_machine() {
    is_ipv4 "$1" && ip -4 -o addr show | awk -v a="$1" '$2 !~ /^otap/ { sub("/.*", "", $4); if ($4 == a) found = 1 } END { exit !found }'
}
# Says that <listener> is on every address of this machine, at <port>, and why; again at the end
# (say_again), where no screen clearing or progress line hides it.
NOTES=()
on_every_address() {
    NOTES+=("$1 listens on every address of this machine (0.0.0.0:$2): $3. On a machine with more than one IPv4 address, a Sandbox of another server can reach it at an address that server does not keep its Sandboxes from (docs/operations/expose-control.md, The ports)")
    echo "   ${NOTES[-1]}"
}
say_again() {
    local note
    for note in "${NOTES[@]}"; do printf '\nNote: %s\n' "$note"; done
}

install_packages() {
    local missing=() p
    for p in "$@"; do
        dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q '^install ok installed$' || missing+=("$p")
    done
    [ ${#missing[@]} -gt 0 ] || return 0
    echo "   installing ${missing[*]}"
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends "${missing[@]}" >/dev/null || die "apt-get install failed for: ${missing[*]}"
}

system_user() {
    getent passwd "$1" >/dev/null && return 0
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$1"
    echo "   created the user $1"
}

# What setup's temporary files and directories are named with: <final name>.<mark>.XXXXXX, next
# to the file they become.
TEMP_MARK=ortam-setup
# The files setup writes through a temporary one: each one's temporaries are <it>.<mark>.XXXXXX.
temp_targets() {
    every_file print_installed
    printf '%s\n' "$INSTALLED" "$CONTROL_ENV" "$NODE_ENV" "$ETC/ssh.env" "$API_CA" "$API_CERT" \
        "$API_KEY" "$CONTROL_SECRETS/master.key" "$CONTROL_SECRETS/s3.credentials" "$CONTROL_SECRETS/database.url" \
        "$KEY_COPY_MARK" "$PGBACKREST_CONF" "$PG_ORTAM_CONF" "$JOIN_TOKEN" "$SSH_HOST_KEY" "$ETC/api-certificate"
}
print_installed() { echo "$2"; }

# Removes what a run that was killed (where its cleanup cannot run) left: the temporaries of the
# files setup writes, and nothing else; in the two directories that hold setup's images alone,
# any of its temporaries, and of the udev rule of any group (the group is not known yet). Called
# once the lock is held, so no other run is making any.
remove_stale_temps() {
    local target
    while IFS= read -r target; do
        remove_left "$target".$TEMP_MARK.??????
    done < <(temp_targets)
    remove_left "$IMAGE_OUT"/*.$TEMP_MARK.?????? "$PINNED"/*.$TEMP_MARK.?????? "$UDEV_RULES_DIR"/59-ortam-*.rules.$TEMP_MARK.??????
}
remove_left() {
    local left
    for left in "$@"; do
        [ -e "$left" ] || [ -L "$left" ] || continue
        rm -rf -- "${left:?}"
        echo "   removed $left, left by a run that was stopped"
    done
}

# Temporary files and directories, removed however setup ends: an interrupted run leaves no
# secret behind in one.
CLEANUP=()
cleanup() {
    local path
    for path in "${CLEANUP[@]}"; do rm -rf -- "${path:?}"; done
}
trap cleanup EXIT
# A signal ends the run through `exit`, which runs the cleanup.
trap 'exit 130' INT TERM

# Sets TMP to a new temporary file next to <path>, on the same filesystem, so that `mv` replaces
# <path> in one step. Called in this shell, not in $(...), so that the cleanup knows the file.
temp_next_to() {
    TMP=$(mktemp "$1.$TEMP_MARK.XXXXXX")
    CLEANUP+=("$TMP")
}

# Puts stdin at <path>, <owner>'s with <mode>, in one step: a later run or a reader sees the old
# file or the new one, never part of one. Sets CHANGED=1 when anything changed. Never called on
# the left of && or ||, where bash would not stop at a failing step inside it.
put() {
    local path=$1 mode=$2 owner=${3:-root} tmp
    [ -d "${path%/*}" ] || install -d -m 0755 "${path%/*}"
    temp_next_to "$path"
    tmp=$TMP
    cat >"$tmp"
    if [ -f "$path" ] && cmp -s "$tmp" "$path" && [ "$(stat -c %a:%U:%G "$path")" = "${mode#0}:$owner:$owner" ]; then
        rm -f "$tmp"
        return 0
    fi
    chmod "$mode" "$tmp"
    chown "$owner:$owner" "$tmp"
    mv -f "$tmp" "$path"
    CHANGED=1
    echo "   wrote $path"
}

# Writes stdin to <path> as <owner>'s file of mode 0400, unless <path> exists: a secret is
# created once and never replaced. The secret goes through stdin only, never an argument.
new_secret() {
    local path=$1 owner=$2 tmp
    if [ -e "$path" ]; then
        cat >/dev/null
        # Kept as it is, but its owner's alone: a copy put back by hand before setup made its user
        # (the Master Key, when Control's database is restored onto a new machine) is root's.
        [ -f "$path" ] && [ ! -L "$path" ] || die "$path is not a file: put the file itself there"
        chown "$owner:$owner" "$path"
        chmod 0400 "$path"
        return 0
    fi
    temp_next_to "$path"
    tmp=$TMP
    cat >"$tmp"
    # A command that failed before it wrote leaves nothing to keep.
    [ -s "$tmp" ] || die "nothing to write to $path"
    chmod 0400 "$tmp"
    chown "$owner:$owner" "$tmp"
    # A link is created only where nothing is: a file that appeared meanwhile is kept.
    ln "$tmp" "$path" || die "$path appeared while setup was writing it"
    rm -f "$tmp"
    echo "   created $path"
}

# The value of KEY= in an env file setup wrote.
env_value() { sed -n "s/^$2=//p" "$1" | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"; }

# Runs ortam-control (the installed one, or the program given to run_control) as its service user,
# with the settings in control.env.
# shellcheck disable=SC2086
run_control() { (control_env && runuser -u ortam-control -- "$1" ${ORTAM_CONTROL_ARGS:-} "${@:2}"); }
as_control() { run_control "$BIN/ortam-control" "$@"; }

finish() {
    step "doctor"
    "$HERE/doctor.sh"
}

# ===================================== Control =====================================

ADDRESS="" INTERNAL_ADDRESS="" S3_ENDPOINT="" S3_REGION="" S3_BUCKET="" BACKUP_BUCKET="" S3_CREDENTIALS="" ARTIFACTS_URL="" BUILD_IMAGES=0 RESTORED=0

control_settings() {
    step "settings"
    if [ -f "$CONTROL_ENV" ]; then
        local recorded
        recorded=$(env_value "$CONTROL_ENV" ORTAM_API_URL)
        recorded=${recorded#https://}
        same_or_die "--address" "$ADDRESS" "${recorded%:"$API_PORT"}"
        same_or_die "--internal-address" "$INTERNAL_ADDRESS" "$(internal_host)"
        same_or_die "--s3-endpoint" "$S3_ENDPOINT" "$(env_value "$CONTROL_ENV" ORTAM_S3_ENDPOINT)"
        same_or_die "--s3-region" "$S3_REGION" "$(env_value "$CONTROL_ENV" ORTAM_S3_REGION)"
        same_or_die "--s3-bucket" "$S3_BUCKET" "$(env_value "$CONTROL_ENV" ORTAM_S3_BUCKET)"
        echo "   as recorded in $CONTROL_ENV"
        return 0
    fi
    # --backup-bucket too, unless a pgBackRest configuration of the stanza is there (a restore's).
    [ -n "$ADDRESS" ] && [ -n "$S3_ENDPOINT" ] && [ -n "$S3_REGION" ] && [ -n "$S3_BUCKET" ] && [ -n "$S3_CREDENTIALS" ] &&
        { [ -n "$BACKUP_BUCKET" ] || grep -qs "^\[$STANZA\]" "$PGBACKREST_CONF"; } ||
        die "the first run needs --address, --s3-endpoint, --s3-region, --s3-bucket, --backup-bucket and --s3-credentials-file"
    valid_address "$ADDRESS" || die "--address $ADDRESS is not a host name or an IPv4 address"
    local addresses
    addresses=$(machine_addresses | paste -sd ' ')
    if [ -z "$INTERNAL_ADDRESS" ]; then
        [[ "$addresses" != *" "* ]] ||
            die "this machine has more than one IPv4 address ($addresses): give --internal-address, the one your servers reach Control at (they give it as --control), or --internal-address 0.0.0.0 to listen on every address if they reach Control through NAT"
    elif [ "$INTERNAL_ADDRESS" != 0.0.0.0 ]; then
        on_this_machine "$INTERNAL_ADDRESS" ||
            die "--internal-address $INTERNAL_ADDRESS is not an IPv4 address of this machine ($addresses): give the one your servers reach Control at, or 0.0.0.0 if they reach it through NAT"
    fi
    [[ "$S3_ENDPOINT" =~ ^https://[A-Za-z0-9.-]+$ ]] ||
        die "--s3-endpoint must be https://<host>, without a port or a path (found $S3_ENDPOINT)"
    [[ "$S3_REGION" =~ ^[A-Za-z0-9._-]+$ ]] || die "--s3-region $S3_REGION is not a region name"
    [[ "$S3_BUCKET" =~ ^[a-z0-9][a-z0-9.-]+$ ]] || die "--s3-bucket $S3_BUCKET is not a bucket name"
    [ -z "$BACKUP_BUCKET" ] || backup_bucket_valid
    install -d -m 0755 "$ETC"
    put "$CONTROL_ENV" 0644 <<EOF
# Written by deploy/setup.sh. The settings of ortam-control (deploy/systemd/ortam-control.service).
# Its secret files are in $CONTROL_SECRETS, where ortam-control looks for them by default.
ORTAM_API_URL=https://$ADDRESS:$API_PORT
ORTAM_S3_ENDPOINT=$S3_ENDPOINT
ORTAM_S3_REGION=$S3_REGION
ORTAM_S3_BUCKET=$S3_BUCKET
ORTAM_INTERNAL_ADDRESS=$INTERNAL_ADDRESS
ORTAM_CONTROL_ARGS="--listen 0.0.0.0:$API_PORT --internal-listen ${INTERNAL_ADDRESS:-0.0.0.0}:$INTERNAL_PORT --tls-cert $API_CERT --tls-key $API_KEY"
EOF
}

# The host of Control's --internal-listen in control.env (Control's own default without one).
internal_host() {
    local listen
    listen=$(unset ORTAM_CONTROL_ARGS; control_env && control_setting --internal-listen "127.0.0.1:$INTERNAL_PORT")
    listen=${listen//[\"\']/}
    echo "${listen%:*}"
}

# The backup bucket is a bucket name, and not the Sandboxes' bucket: one that is full would stop
# the backups and the WAL archive with it.
backup_bucket_valid() {
    [[ "$BACKUP_BUCKET" =~ ^[a-z0-9][a-z0-9.-]+$ ]] || die "--backup-bucket $BACKUP_BUCKET is not a bucket name"
    [ "$BACKUP_BUCKET" != "$S3_BUCKET" ] ||
        die "--backup-bucket must be another bucket than --s3-bucket: a full Sandbox bucket would stop the database backups"
}

# A setting given again must be the one recorded.
same_or_die() {
    [ -z "$2" ] || [ "$2" = "$3" ] || die "$1 $2 differs from the recorded $3: setup does not change a setting; see $CONTROL_ENV"
}

# The two lines `access_key=` and `secret_key=`, and nothing else; the values are not shown.
valid_credentials() {
    [ "$(grep -c . "$1")" = 2 ] && grep -qE '^access_key=[^[:space:]<>]+$' "$1" && grep -qE '^secret_key=[^[:space:]<>]+$' "$1"
}

control_secrets() {
    step "Master Key, storage credentials, database password"
    system_user ortam-control
    install -d -m 0700 -o ortam-control -g ortam-control "$CONTROL_SECRETS"
    # In this shell, not a pipeline, so that its cleanup and its checks apply.
    new_secret "$CONTROL_SECRETS/master.key" ortam-control < <(openssl rand -hex 32)
    if [ -n "$S3_CREDENTIALS" ]; then
        valid_credentials "$S3_CREDENTIALS" || die "$S3_CREDENTIALS must hold exactly two lines, access_key=<key> and secret_key=<secret>, without spaces, < or >"
        if [ -e "$CONTROL_SECRETS/s3.credentials" ] && ! cmp -s "$S3_CREDENTIALS" "$CONTROL_SECRETS/s3.credentials"; then
            die "$CONTROL_SECRETS/s3.credentials exists and holds other credentials: setup does not replace them"
        fi
        new_secret "$CONTROL_SECRETS/s3.credentials" ortam-control <"$S3_CREDENTIALS"
    fi
    [ -e "$CONTROL_SECRETS/s3.credentials" ] || die "no storage credentials yet: give --s3-credentials-file"
    local password
    password=$(openssl rand -hex 24)
    new_secret "$CONTROL_SECRETS/database.url" ortam-control < <(printf 'postgres://ortam:%s@127.0.0.1:5432/ortam\n' "$password")
}

# The pgBackRest configuration, from deploy/pgbackrest/pgbackrest.conf.example: the repository
# is in the backup bucket under /pgbackrest, encrypted with a passphrase made here. The file is
# the record of the backup bucket.
pgbackrest_config() {
    step "pgBackRest configuration"
    local packaged recorded
    packaged=$(dpkg-query -W -f '${Conffiles}' pgbackrest | awk -v f="$PGBACKREST_CONF" '$1 == f { print $2 }')
    if [ -e "$PGBACKREST_CONF" ] && [ "$(md5sum <"$PGBACKREST_CONF" | cut -d' ' -f1)" != "$packaged" ]; then
        grep -q '^\[ortam\]' "$PGBACKREST_CONF" && [ -n "$(pgbackrest_passphrase)" ] ||
            die "$PGBACKREST_CONF is not setup's and has no [ortam] stanza with a passphrase: move it away and run setup again"
        # It holds the storage keys and the passphrase: postgres's, no one else's. Made so first:
        # pgBackRest is asked about it as postgres.
        chown postgres:postgres "$PGBACKREST_CONF"
        chmod 0640 "$PGBACKREST_CONF"
        if [ -n "$BACKUP_BUCKET" ]; then
            recorded=$(pgbackrest_setting repo1-s3-bucket)
            [ "$BACKUP_BUCKET" = "$recorded" ] ||
                die "--backup-bucket $BACKUP_BUCKET differs from the recorded ${recorded:-(none)}: setup does not change a setting; see $PGBACKREST_CONF"
        fi
        echo "   $PGBACKREST_CONF is in place"
        return 0
    fi
    [ -n "$BACKUP_BUCKET" ] || die "the first run needs --backup-bucket"
    backup_bucket_valid
    local conf access secret
    conf=$(<"$HERE/pgbackrest/pgbackrest.conf.example")
    access=$(sed -n 's/^access_key=//p' "$CONTROL_SECRETS/s3.credentials")
    secret=$(sed -n 's/^secret_key=//p' "$CONTROL_SECRETS/s3.credentials")
    conf=${conf//<s3-endpoint-host>/${S3_ENDPOINT#https://}}
    conf=${conf//<region>/$S3_REGION}
    conf=${conf//<backup-bucket>/$BACKUP_BUCKET}
    conf=${conf//<pg-version>/$PG_VERSION}
    conf=${conf//<long-random-passphrase>/$(openssl rand -hex 32)}
    # Checked before the keys go in, which may hold any character.
    [ "$(grep -o '<[a-z0-9-]*>' <<<"$conf" | sort | tr '\n' ' ')" = "<access-key> <secret-key> " ] ||
        die "deploy/pgbackrest/pgbackrest.conf.example has a placeholder setup does not fill"
    conf=${conf//<access-key>/$access}
    conf=${conf//<secret-key>/$secret}
    backup_bucket_unused "$conf"
    put "$PGBACKREST_CONF" 0640 postgres <<<"$conf"
}

# Stops when the backup bucket already holds a repository of the stanza, before the pgBackRest
# configuration is written and the keys are shown: the backup bucket is recorded nowhere else yet,
# so a run with another --backup-bucket goes on. A new install has a passphrase made now, with
# which no repository there can be read: it is another install's, or an earlier install's. A
# bucket that cannot be listed goes on, and stanza-create says why it fails. $1 is the new
# configuration.
backup_bucket_unused() {
    local conf found dir
    temp_next_to "$PGBACKREST_CONF"
    conf=$TMP
    # Made postgres's before the keys go in.
    chmod 0640 "$conf"
    chown postgres:postgres "$conf"
    cat >"$conf" <<<"$1"
    found=$(for dir in archive backup; do
        runuser -u postgres -- env -i "PATH=$PATH" pgbackrest --config="$conf" --stanza="$STANZA" \
            --log-level-console=off repo-ls "$dir/$STANZA" 2>/dev/null || true
    done)
    rm -f "$conf"
    [ -z "$found" ] ||
        die "the backup bucket $BACKUP_BUCKET already holds a pgBackRest repository of stanza $STANZA (under pgbackrest/archive/$STANZA or pgbackrest/backup/$STANZA), which this new install cannot read: another install's, or an earlier install's. Give --backup-bucket an empty bucket of its own; or, if nothing in that repository is needed, delete everything under pgbackrest/ in $BACKUP_BUCKET; then run setup again. To bring back the install whose backups they are, follow docs/operations/disaster-recovery.md on a server where setup has not run"
}

# Shows bytes other than printable ASCII, tabs and newlines as \xNN: pgBackRest's errors can
# hold what it decrypted with a passphrase that is not the repository's.
printable() { perl -C0 -pe 's/([^\t\n\x20-\x7e])/sprintf("\\x%02x", ord $1)/ge'; }

# The operator shows a copy of the Master Key and the backup passphrase made outside this
# server: both are shown once, the screen is cleared, and both must be pasted back. Without
# them no saved Sandbox can be read after this server is lost.
key_copy() {
    step "copy of the Master Key and the backup passphrase"
    if key_copy_confirmed 2>/dev/null; then
        echo "   confirmed on $(sed -n 's/^confirmed_at=//p' "$KEY_COPY_MARK")"
        return 0
    fi
    { : </dev/tty; } 2>/dev/null || die "the copy of the Master Key must be confirmed at a terminal: run setup again in one"
    local key pass typed_key typed_pass
    key=$(tr -d '\n' <"$CONTROL_SECRETS/master.key")
    pass=$(pgbackrest_passphrase)
    [ -n "$key" ] && [ -n "$pass" ] || die "the Master Key or the backup passphrase is empty"
    cat >/dev/tty <<EOF

    Store these two values outside this server now, for example in your password manager.
    Without them, no saved Sandbox and no database backup can be read after a disaster.
    They are shown this once.

      Master Key:         $key
      Backup passphrase:  $pass

EOF
    printf '    Press Enter once both are stored outside this server. ' >/dev/tty
    read -r _ </dev/tty
    # Clears the screen and the terminal's scrollback.
    printf '\033[3J\033[H\033[2J' >/dev/tty
    printf '    Paste the Master Key from your copy: ' >/dev/tty
    read -r -s typed_key </dev/tty
    echo >/dev/tty
    printf '    Paste the backup passphrase from your copy: ' >/dev/tty
    read -r -s typed_pass </dev/tty
    echo >/dev/tty
    [ "$typed_key" = "$key" ] && [ "$typed_pass" = "$pass" ] ||
        die "what was pasted is not the Master Key and the passphrase: run setup again, it shows them again"
    put "$KEY_COPY_MARK" 0600 <<<"$(printf 'sha256=%s\nconfirmed_at=%s' "$(key_copy_fingerprint)" "$(date -u +%FT%TZ)")"
    echo "   confirmed"
}

# What PostgreSQL's configuration files say, which a running server may not have taken over.
configured_archive_mode() {
    runuser -u postgres -- "/usr/lib/postgresql/$PG_VERSION/bin/postgres" -C archive_mode \
        -D "/var/lib/postgresql/$PG_VERSION/main" -c "config_file=/etc/postgresql/$PG_VERSION/main/postgresql.conf"
}

# Stops unless PostgreSQL is not recovering: nothing is changed (no restart, no role) during a
# restore that has not finished. Fails closed: a recovery or standby signal file, PostgreSQL
# starting, or PostgreSQL running and not answering, all stop. A cluster that is not running and
# has no signal file (a fresh install) goes on.
postgresql_not_recovering() {
    local recovering signal
    for signal in recovery.signal standby.signal; do
        [ ! -e "$PG_DATA/$signal" ] ||
            die "PostgreSQL is set to recover ($PG_DATA/$signal): start it and wait until the restore has finished and it takes writes, then run setup again"
    done
    case "$(systemctl show -p ActiveState --value "$1")" in
        active)
            # Its answer alone: psql's warnings (a working directory postgres cannot enter) go to
            # the terminal.
            recovering=$(runuser -u postgres -- psql -tAXc 'SELECT pg_is_in_recovery()') ||
                die "PostgreSQL does not answer (psql's error is above)"
            [ "$recovering" = f ] ||
                die "PostgreSQL is still recovering (a restore that has not finished): wait until it takes writes, then run setup again"
            ;;
        activating | reloading | deactivating)
            die "PostgreSQL is starting or stopping: wait until it runs, then run setup again" ;;
    esac
}

postgresql() {
    step "PostgreSQL $PG_VERSION: WAL archiving, the database and its user"
    local unit=postgresql@$PG_VERSION-main conf=$PG_ORTAM_CONF password configured
    postgresql_not_recovering "$unit"
    CHANGED=0
    # Written once: settings edited since are kept.
    if [ ! -f "$conf" ]; then
        put "$conf" 0644 postgres <"$HERE/pgbackrest/postgresql.conf.snippet"
    elif ! cmp -s "$conf" "$HERE/pgbackrest/postgresql.conf.snippet"; then
        echo "   $conf differs from this release's: kept"
    fi
    systemctl enable -q "$unit"
    # WAL archiving takes a restart. A run stopped before the restart is caught here as well.
    if [ "$CHANGED" = 1 ] || ! systemctl is-active -q "$unit"; then
        systemctl restart "$unit"
    elif [ "$(runuser -u postgres -- psql -tAXc 'SHOW archive_mode')" = off ]; then
        configured=$(configured_archive_mode) || die "PostgreSQL's configuration cannot be read: correct it and run setup again"
        [ "$configured" != off ] ||
            die "archive_mode is off in PostgreSQL's configuration: Control needs WAL archiving; see $HERE/pgbackrest/postgresql.conf.snippet"
        systemctl restart "$unit"
    fi
    password=$(sed -n 's|^postgres://ortam:\([0-9a-f]*\)@.*|\1|p' "$CONTROL_SECRETS/database.url")
    [ -n "$password" ] || die "$CONTROL_SECRETS/database.url is not the URL setup writes"
    # The password goes in through stdin, so it is in no process's arguments. Setting it on
    # every run makes the role match the file after any interrupted run.
    runuser -u postgres -- psql -qX -v ON_ERROR_STOP=1 >/dev/null <<EOF
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET log_min_duration_sample = -1;
SET log_statement_sample_rate = 0;
SET log_transaction_sample_rate = 0;
SET log_min_error_statement = panic;
SELECT 'CREATE ROLE ortam LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ortam') \gexec
ALTER ROLE ortam PASSWORD '$password';
SELECT 'CREATE DATABASE ortam OWNER ortam' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'ortam') \gexec
EOF
    # Function rights belong to a database: these are for the one Control uses.
    runuser -u postgres -- psql -qX -v ON_ERROR_STOP=1 -d ortam >/dev/null <<EOF
GRANT EXECUTE ON FUNCTION pg_switch_wal(), pg_ls_waldir(), pg_ls_archive_statusdir() TO ortam;
EOF
}

pgbackrest_stanza() {
    step "pgBackRest stanza $STANZA"
    local rc=0
    runuser -u postgres -- pgbackrest --stanza="$STANZA" --log-level-console=warn stanza-create 2>&1 | printable >&2 || rc=$?
    case $rc in
        0) ;;
        # Its errors when the repository's info files do not match the database (28) or the
        # passphrase does not decrypt them (29 or 95, as the decrypted bytes happen to fall).
        28 | 29 | 95)
            die "pgBackRest could not create the stanza $STANZA (exit $rc; its error is above). This usually means that the repository in the backup bucket $(pgbackrest_setting repo1-s3-bucket) was not made with this server's database and the passphrase in $PGBACKREST_CONF: another install's, an earlier install's, or a passphrase that differs from your copy. Setup does not change that repository" ;;
        *) die "pgBackRest could not create the stanza $STANZA (exit $rc; its error is above)" ;;
    esac
    runuser -u postgres -- pgbackrest --stanza="$STANZA" --log-level-console=warn check
    echo "   archiving works"
}

# A certificate authority of its own for the API, made once: clients trust $API_CA. Its key is
# not kept, so it signs nothing else. To use a certificate of your own instead, replace
# $API_CERT and $API_KEY and restart ortam-control (docs/operations/expose-control.md).
api_certificate() {
    step "API certificate for $ADDRESS"
    if [ -e "$API_KEY" ]; then echo "   in place"; return 0; fi
    local tmp san
    # Next to the key's final place: root's alone, and removed however setup ends.
    tmp=$(mktemp -d "$ETC/api-certificate.$TEMP_MARK.XXXXXX")
    CLEANUP+=("$tmp")
    san=DNS:$ADDRESS
    ! is_ipv4 "$ADDRESS" || san=IP:$ADDRESS
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=Ortam API CA" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
        -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$ADDRESS" \
        -keyout "$tmp/api.key" -out "$tmp/api.csr" 2>/dev/null
    printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' \
        "$san" >"$tmp/ext"
    openssl x509 -req -in "$tmp/api.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -days 3650 \
        -set_serial "0x$(openssl rand -hex 16)" -extfile "$tmp/ext" -out "$tmp/api.crt" 2>/dev/null
    put "$API_CA" 0644 <"$tmp/ca.crt"
    put "$API_CERT" 0644 <"$tmp/api.crt"
    new_secret "$API_KEY" ortam-control <"$tmp/api.key"
    rm -rf "${tmp:?}"
    echo "   wrote $API_CA (give it to clients: ortam login --ca-cert) and $API_CERT"
}

bootstrapped() {
    local sql=(runuser -u postgres -- psql -d ortam -tAXc)
    [ "$("${sql[@]}" "SELECT to_regclass('public.cluster_state') IS NOT NULL")" = t ] &&
        [ "$("${sql[@]}" "SELECT bootstrap_organization_id IS NOT NULL FROM cluster_state WHERE id = 1")" = t ]
}

bootstrap() {
    step "cluster CA, SSH host CA and the first operator API key"
    local staged=$CONTROL_SECRETS/operator.key
    if bootstrapped; then
        echo "   bootstrapped before"
        # A run stopped between the bootstrap and the move below left the key here.
        [ -e "$staged" ] || return 0
    else
        # Left by a bootstrap that did not finish: the database holds no key, so neither does it.
        rm -f "$staged"
        runuser -u ortam-control -- "$BIN/ortam-control" bootstrap --key-file "$staged" >/dev/null
    fi
    chown root:root "$staged"
    chmod 0400 "$staged"
    mv "$staged" "$OPERATOR_KEY"
    echo "   the operator API key is in $OPERATOR_KEY"
}

control_units() {
    step "services"
    # Also when nothing changed in this run: a run stopped before it got here installed the files.
    systemctl daemon-reload
    if [[ "$SCHEMA_ANSWER" == restored:* ]]; then
        RESTORED=1
        # It refuses to serve the database until then, and systemd would start it every 2 s (also
        # from `activating`, which is not `active`), at boot too: off and not enabled, until the
        # run of setup after mark-restored and the new backup enables it.
        systemctl disable -q --now ortam-control.service
        echo "   the database was restored: ortam-control is not started until it is marked restored"
        return 0
    fi
    systemctl enable -q ortam-control.service
    # Restarted on every run, as are the backup timer and the node's services: one left running could go
    # on as an older unit had it (an edit setup put back), which ortam-doctor cannot see.
    systemctl restart ortam-control.service
    wait_for_api
}

# Asks this release's ortam-control whether it can take the database (check --schema: it reads
# the database and nothing else; the program that owns the schema decides), run from a copy next
# to the installed one, which its user can reach (a release unpacked in a home directory is not).
# Sets SCHEMA_ANSWER to its line, "current: ...", "older: ..." or "restored: ..."; stops with
# what it says otherwise (a newer release's schema, a migration that did not finish, PostgreSQL
# still recovering or not answering).
schema_answer() {
    local program errors
    [ -x "$RELEASE/bin/ortam-control" ] || die "$RELEASE/bin/ortam-control is missing from the release, or not executable"
    temp_next_to "$BIN/ortam-control"
    program=$TMP
    temp_next_to "$BIN/ortam-control"
    errors=$TMP
    install -m 0755 "$RELEASE/bin/ortam-control" "$program"
    # Its answer is what it prints; its logs and errors go to stderr.
    SCHEMA_ANSWER=$(run_control "$program" check --schema 2>"$errors") ||
        die "ortam-control of this release does not take the database: $(cat "$errors")"
    rm -f "$program" "$errors"
    case "$SCHEMA_ANSWER" in
        current:* | older:* | restored:*) ;;
        *) die "ortam-control of this release answered what setup does not know: $SCHEMA_ANSWER" ;;
    esac
}

# The files step of setup.sh control: first whether this release's ortam-control takes the
# database (a restored one, a newer release's), then the release's files.
control_programs() {
    step "files"
    schema_answer
    echo "   ortam-control of this release: $SCHEMA_ANSWER"
    install_release control
}

# What is left after setup on a restored database: docs/operations/disaster-recovery.md.
restored_next() {
    cat <<EOF

Control is set up on a restored database, and ortam-control is not started: it serves the
database only once it is marked restored (docs/operations/disaster-recovery.md). Next:
  sudo -u ortam-control ortam-control mark-restored --confirm-old-control-stopped
compare the nodes it lists with your servers, then run it again with --nodes-verified (and
--missing-node <id> for a server it does not list), read its review, and then:
  sudo systemctl start ortam-backup@full.service
  sudo deploy/setup.sh control${ARTIFACTS_URL:+ --artifacts-url $ARTIFACTS_URL}$([ "$BUILD_IMAGES" = 0 ] || echo " --build-images")
EOF
}

wait_for_api() {
    local deadline=$((SECONDS + 60))
    until api_answers >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || die "the API does not answer at $(env_value "$CONTROL_ENV" ORTAM_API_URL): journalctl -u ortam-control"
        sleep 1
    done
    echo "   the API answers at $(env_value "$CONTROL_ENV" ORTAM_API_URL)"
}

first_backup() {
    step "first full backup"
    local reported
    reported=$(runuser -u postgres -- psql -d ortam -tAXc \
        "SELECT COALESCE(last_backup_ok_at > now() - interval '1 day' AND (restored_at IS NULL OR last_backup_ok_at > restored_at), false)
         FROM cluster_state WHERE id = 1")
    if [ "$reported" = t ]; then
        echo "   a backup was reported to Control within the last day"
    else
        systemctl start ortam-backup@full.service ||
            die "the first backup failed: journalctl -u ortam-backup@full.service"
        echo "   taken and reported to Control"
    fi
    systemctl enable -q ortam-backup-full.timer
    restart_backups
}

# The base image and the kernel Sandboxes boot, registered with Control: the ones this release
# names in deploy/artifacts/, downloaded, or with --build-images built here from source.
images() {
    if [ "$BUILD_IMAGES" = 1 ]; then
        build_images
        return
    fi
    step "base image and kernel"
    local url
    url=${ARTIFACTS_URL:-$(sed -n '/^[[:space:]]*[^[:space:]#]/{s/^[[:space:]]*//;s/[[:space:]]*$//;p;q}' "$ARTIFACTS/url")}
    url=${url%/}
    fetch_and_register base "$ARTIFACTS/base.json" "$url"
    fetch_and_register kernel "$ARTIFACTS/kernel.json" "$url"
}

# Downloads the archive a pinned manifest of this release names, unless it is here already,
# and registers it only when its SHA-256 is the pinned one. Control then checks the image in it
# against the manifest's raw SHA-256 and size. The hashes come from the release, never from
# the place the archive is downloaded from.
fetch_and_register() {
    local kind=$1 manifest=$2 url=$3 archive bytes want version path tmp
    archive=$(jq -r .archive "$manifest")
    bytes=$(jq -r .archive_bytes "$manifest")
    want=$(jq -r .archive_sha256 "$manifest")
    version=$(jq -r .version "$manifest")
    if registered "$kind" "$manifest"; then return 0; fi
    [[ "$archive" =~ ^[A-Za-z0-9._-]+\.img\.zst$ ]] && [[ "$version" =~ ^[A-Za-z0-9._-]+$ ]] && [[ "$want" =~ ^[0-9a-f]{64}$ ]] &&
        [[ "$bytes" =~ ^[1-9][0-9]*$ ]] ||
        die "$manifest is not a pinned manifest"
    path=$IMAGE_OUT/$archive
    if [ ! -f "$path" ] || [ "$(sha256_of "$path")" != "$want" ]; then
        [ -n "$url" ] || die "this release names no place to download its base image and kernel from: give --artifacts-url <URL>, or --build-images"
        install -d -m 0755 "$IMAGE_OUT"
        temp_next_to "$path"
        tmp=$TMP
        echo "   downloading $url/$archive"
        # No more than the pinned size is written, whatever the server sends.
        curl -fsSL --retry 3 --max-filesize "$bytes" -o "$tmp" "$url/$archive" || die "could not download $url/$archive"
        [ "$(sha256_of "$tmp")" = "$want" ] || die "$url/$archive is not the archive this release pins (SHA-256 $want): refused"
        chmod 0644 "$tmp"
        mv -f "$tmp" "$path"
    fi
    # Next to the archive, where ortam-control may read it: the release directory may be in a
    # home directory it cannot enter.
    install -d -m 0755 "$PINNED"
    put "$PINNED/$version.json" 0644 <"$manifest"
    register "$kind" "$PINNED/$version.json" "$path"
}

# Builds both from source, as the release did. The same inputs give the same bytes, and an
# earlier build of the same inputs is reused.
build_images() {
    step "base image and kernel, built here (the first build downloads about 450 MB of packages)"
    install_packages "${IMAGE_BUILD_PACKAGES[@]}"
    local manifest
    manifest=$("$RELEASE/images/build-base.sh" --out "$IMAGE_OUT" | tee /dev/stderr | tail -n 1)
    register base "$manifest" "$(dirname "$manifest")/$(jq -r .archive "$manifest")"
    manifest=$("$RELEASE/images/build-kernel.sh" --out "$IMAGE_OUT" | tee /dev/stderr | tail -n 1)
    register kernel "$manifest" "$(dirname "$manifest")/$(jq -r .archive "$manifest")"
}

# Registered before: Control checked it then, and checking again downloads it from the bucket.
registered() {
    local kind=$1 manifest=$2 version
    version=$(jq -r .version "$manifest")
    as_control "$kind" list | jq -e --arg v "$version" --arg s "$(jq -r .sha256 "$manifest")" \
        '(.bases // .kernels)[] | select(.version == $v and .sha256 == $s and .deleted_at == null)' >/dev/null || return 1
    echo "   $kind $version is registered"
}

register() {
    local kind=$1 manifest=$2 image=$3
    if registered "$kind" "$manifest"; then return 0; fi
    as_control "$kind" add "$manifest" "$image" >/dev/null
    echo "   registered $kind $(jq -r .version "$manifest")"
}

control_main() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --address) ADDRESS=${2:?}; shift 2 ;;
            --internal-address) INTERNAL_ADDRESS=${2:?}; shift 2 ;;
            --s3-endpoint) S3_ENDPOINT=${2:?}; shift 2 ;;
            --s3-region) S3_REGION=${2:?}; shift 2 ;;
            --s3-bucket) S3_BUCKET=${2:?}; shift 2 ;;
            --backup-bucket) BACKUP_BUCKET=${2:?}; shift 2 ;;
            --s3-credentials-file) S3_CREDENTIALS=${2:?}; shift 2 ;;
            --artifacts-url) ARTIFACTS_URL=${2:?}; ARTIFACTS_URL=${ARTIFACTS_URL%/}; shift 2 ;;
            --build-images) BUILD_IMAGES=1; shift ;;
            *) usage ;;
        esac
    done
    preflight
    lock
    machine_takes_this_release control
    control_settings
    ADDRESS=$(env_value "$CONTROL_ENV" ORTAM_API_URL) ADDRESS=${ADDRESS#https://} ADDRESS=${ADDRESS%:"$API_PORT"}
    S3_ENDPOINT=$(env_value "$CONTROL_ENV" ORTAM_S3_ENDPOINT)
    S3_REGION=$(env_value "$CONTROL_ENV" ORTAM_S3_REGION)
    S3_BUCKET=$(env_value "$CONTROL_ENV" ORTAM_S3_BUCKET)
    step "packages"
    install_packages "${CONTROL_PACKAGES[@]}"
    control_secrets
    pgbackrest_config
    key_copy
    postgresql
    control_programs
    pgbackrest_stanza
    api_certificate
    bootstrap
    control_units
    if [ "$RESTORED" = 1 ]; then
        restored_next
        return 0
    fi
    first_backup
    images
    record_with control
    finish
    cat <<EOF

Control is set up. Its API: $(env_value "$CONTROL_ENV" ORTAM_API_URL)
On your computer, with the ortam CLI:
  scp <this server>:$API_CA ortam-api-ca.crt
  ssh <this server> sudo cat $OPERATOR_KEY | ortam login --url $(env_value "$CONTROL_ENV" ORTAM_API_URL) --ca-cert ortam-api-ca.crt
then delete $OPERATOR_KEY here. To add a server: docs/operations/install.md.
EOF
}

# ======================================= Node =======================================

CONTROL_ADDRESS="" TOKEN_FILE=""

node_settings() {
    step "settings"
    if [ -f "$NODE_ENV" ]; then
        local url
        url=$(env_value "$NODE_ENV" ORTAM_NODE_ARGS | grep -oP '(?<=--control-url[ =]https://)[^: ]+')
        [ -z "$CONTROL_ADDRESS" ] || [ "$CONTROL_ADDRESS" = "$url" ] ||
            die "--control $CONTROL_ADDRESS differs from the recorded $url: setup does not change a setting; see $NODE_ENV"
        CONTROL_ADDRESS=$url
        echo "   as recorded in $NODE_ENV"
        return 0
    fi
    [ -n "$CONTROL_ADDRESS" ] || die "the first run needs --control <Control's IPv4 address> and --token-file <file>"
    valid_address "$CONTROL_ADDRESS" || die "--control $CONTROL_ADDRESS is not a host name or an IPv4 address"
    [ -f "$IDENTITY_DIR/identity.pem" ] || [ -n "$TOKEN_FILE" ] || die "the first run needs --token-file <file> from ortam-control node-token"
}

ssh_host_key() {
    step "SSH host key"
    if [ -e "$SSH_HOST_KEY" ]; then
        echo "   in place"
    else
        # Made aside and linked in whole: an interrupted run leaves no partial key in place.
        local dir
        dir=$(mktemp -d "$SSH_HOST_KEY.$TEMP_MARK.XXXXXX")
        CLEANUP+=("$dir")
        ssh-keygen -q -t ed25519 -N "" -C "" -f "$dir/key"
        chmod 0400 "$dir/key"
        chown ortam-ssh:ortam-ssh "$dir/key"
        ln "$dir/key" "$SSH_HOST_KEY"
        echo "   created $SSH_HOST_KEY"
    fi
    chmod 0400 "$SSH_HOST_KEY"
    chown ortam-ssh:ortam-ssh "$SSH_HOST_KEY"
    [ -s "$SSH_HOST_KEY.pub" ] || ssh-keygen -y -f "$SSH_HOST_KEY" >"$SSH_HOST_KEY.pub"
    chmod 0644 "$SSH_HOST_KEY.pub"
}

join() {
    step "enrollment with Control"
    if [ -f "$IDENTITY_DIR/identity.pem" ]; then echo "   enrolled before"; return 0; fi
    local token
    # ortam-node reads a token only from root's own file of mode 0400.
    temp_next_to "$JOIN_TOKEN"
    token=$TMP
    chmod 0400 "$token"
    cat "$TOKEN_FILE" >"$token"
    "$BIN/ortam-node" join --control-url "https://$CONTROL_ADDRESS:$INTERNAL_PORT" \
        --token-file "$token" --identity-dir "$IDENTITY_DIR" >/dev/null
    rm -f "$token"
    echo "   enrolled; delete $TOKEN_FILE, it does not work again"
}

# Sets ENROLLED_HOST to the address Control calls the node <id> at (its enrolled rpc_addr), as
# <program> (an ortam-node) asks Control at <control URL>, when it is an IPv4 address of this
# machine at the <port> the node listens on: the node's RPC listener is put on it. Empty
# otherwise, and setup says why.
enrolled_host() {
    local answer port=$4
    ENROLLED_HOST=""
    # Its logs off: what it prints is its answer, or why it has none.
    if ! answer=$(RUST_LOG=off "$1" enrollment --node-id "$2" --control-url "$3" --identity-dir "$IDENTITY_DIR" 2>&1); then
        on_every_address ortam-node "$port" "Control did not say the address it calls the node at ($(tail -n 1 <<<"$answer")); when it answers, run sudo deploy/setup.sh upgrade from this release to put the node on that address"
        return 0
    fi
    answer=$(tail -n 1 <<<"$answer")
    if [ "${answer##*:}" = "$port" ] && on_this_machine "${answer%:*}"; then
        ENROLLED_HOST=${answer%:*}
    else
        on_every_address ortam-node "$port" "the node is enrolled at $answer, which is not port $port of an IPv4 address of this machine"
    fi
}

# The node id the certificate was issued for.
node_id() {
    openssl x509 -noout -ext subjectAltName -in "$IDENTITY_DIR/identity.pem" |
        sed -n 's/^ *DNS:\(.*\)\.node\.ortam\.internal$/\1/p'
}

node_units() {
    step "services"
    local id unit
    id=$(node_id)
    [ -n "$id" ] || die "$IDENTITY_DIR/identity.pem names no node"
    install -d -m 0755 "$ETC"
    # Written once: settings edited since are kept.
    if [ ! -f "$NODE_ENV" ]; then
        enrolled_host "$BIN/ortam-node" "$id" "https://$CONTROL_ADDRESS:$INTERNAL_PORT" "$NODE_PORT"
        put "$NODE_ENV" 0644 <<EOF
# Written by deploy/setup.sh. The settings of ortam-node (deploy/systemd/ortam-node.service).
ORTAM_NODE_ARGS="--node-id $id --listen ${ENROLLED_HOST:-0.0.0.0}:$NODE_PORT --control-url https://$CONTROL_ADDRESS:$INTERNAL_PORT --vg $VG"
EOF
    fi
    [ -f "$ETC/ssh.env" ] || put "$ETC/ssh.env" 0644 <<EOF
# Written by deploy/setup.sh. The settings of ortam-ssh (deploy/systemd/ortam-ssh.service).
ORTAM_SSH_ARGS="--listen 0.0.0.0:$SSH_PORT"
EOF
    install -d -m 0700 /var/lib/ortam/node
    # Also when nothing changed in this run: a run stopped before it got here installed the files.
    systemctl daemon-reload
    systemctl enable -q "ortam-resume@$VG.service" ortam-node.service ortam-ssh.service
    # Started again on every run, as upgrade does (see control_units).
    node_services_down
    node_services_up
    echo "   node $id is online; SSH on port $SSH_PORT"
    # Set up: what follows only shows the wipe, and Ctrl-C ends it.
    record_with node
    wipe_progress
}

# A group the node just took is wiped before its room is used (ADR 0025): its capacity grows
# as it is. Followed on a terminal; Ctrl-C leaves the rest to the node.
wipe_progress() {
    local left total
    read_node_env
    total=$(group_field vg_size | xargs printf '%.0f')
    while true; do
        left=$(lvs --noheadings --units k --nosuffix -o lv_name,lv_size "$VG" | awk 'length($1) == 22 && $1 ~ /^trash_[0-9a-f]+$/ { s += $2 } END { printf "%.0f", s }')
        [ "${left:-0}" -gt 0 ] || break
        printf '\r   wiping %s: %s GiB of %s GiB left (Ctrl-C leaves it to the node)  ' "$VG" $((left / 1048576)) $((total / 1048576))
        [ -t 1 ] || { echo; return 0; }
        sleep 10
    done
    [ ! -t 1 ] || printf '\r'
    echo "   $VG is wiped"
}

node_main() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --control) CONTROL_ADDRESS=${2:?}; shift 2 ;;
            --token-file) TOKEN_FILE=${2:?}; shift 2 ;;
            *) usage ;;
        esac
    done
    preflight
    lock
    machine_takes_this_release node
    node_settings
    step "host"
    NODE_TAP_BASE=$DEFAULT_TAP_BASE
    [ ! -f "$NODE_ENV" ] || read_node_env
    host_checks "$NODE_TAP_BASE" "$((NODE_TAP_BASE + VM_SLOTS_PER_NODE - 1))"
    [ "$FAILED" = 0 ] || die "this server is not prepared: sudo deploy/host-prepare.sh --pool-device <device> (docs/operations/install.md)"
    step "files"
    install_release node
    ssh_host_key
    join
    node_units
    finish
    say_again
}

# ============================== This machine's release ==============================
# The machine has one release, whichever parts it runs (Control, a node, or both on one server):
# every Ortam file on it is that release's. One record, $INSTALLED, says which (release=, the
# release directory's VERSION; version=, its programs'), which parts' setup finished (parts=,
# none, control, node or both), and the SHA-256 of each file of the set as installed; `end` last.

# Calls <command> <file of the release> <installed file> <mode> for each file of <side>: shared
# (the CLI and ortam-doctor), control (its program, its units and the backup script) or node (its
# programs and units). Every machine holds the whole set, whichever parts it runs.
each_file() {
    local program unit
    case "$1" in
        shared)
            "$2" "$RELEASE/bin/ortam" "$BIN/ortam" 0755
            "$2" "$HERE/doctor.sh" "$SBIN/ortam-doctor" 0755
            ;;
        control)
            "$2" "$RELEASE/bin/ortam-control" "$BIN/ortam-control" 0755
            for unit in "${CONTROL_UNITS[@]}"; do "$2" "$HERE/systemd/$unit" "$UNIT_DIR/$unit" 0644; done
            "$2" "$HERE/pgbackrest/backup-and-report.sh" "$SBIN/ortam-backup" 0755
            ;;
        node)
            for program in "${NODE_PROGRAMS[@]}"; do "$2" "$RELEASE/bin/$program" "$BIN/$program" 0755; done
            for unit in "${NODE_UNITS[@]}"; do "$2" "$HERE/systemd/$unit" "$UNIT_DIR/$unit" 0644; done
            ;;
    esac
}
every_file() { local side; for side in shared control node; do each_file "$side" "$1"; done; }

install_file() { put "$2" "$3" <"$1"; }

# Dies unless the release has <file>, a program executable.
release_has() {
    [ -f "$1" ] || die "$1 is missing from the release"
    [ "$3" != 0755 ] || [ -x "$1" ] || die "$1 of the release is not executable"
}

# Writes the record: this release, the parts given as those whose setup finished, and the SHA-256
# of the release's copy of every file of the set. Through a file synced to disk before it is
# renamed into place: a power cut leaves the record before or this one.
write_record() {
    local version release parts="" part i sha content tmp
    version=$("$RELEASE/bin/ortam" --version | awk '{ print $2 }') && [ -n "$version" ] ||
        die "$RELEASE/bin/ortam does not say its version"
    release=$(<"$RELEASE/VERSION")
    for part in control node; do
        if [[ " $* " == *" $part "* ]]; then parts+="${parts:+ }$part"; fi
    done
    content="# Written by deploy/setup.sh: this machine's release, the parts whose setup finished, and the
# release's files as installed. ortam-doctor checks them. Its last line is the word end.
release=$release
version=$version
parts=$parts"
    # The release's copies, which setup checked or installed; ortam-doctor compares the files
    # there with them. A file that is to be installed still is in it already.
    SOURCES=() INSTALLING=()
    every_file note_installing
    for i in "${!INSTALLING[@]}"; do
        # A statement of its own, so that a file that cannot be read stops setup.
        sha=$(sha256_of "${SOURCES[$i]}")
        [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "the SHA-256 of ${SOURCES[$i]} cannot be read"
        content+=$'\n'"$sha  ${INSTALLING[$i]}"
    done
    content+=$'\n'end
    # A node's first setup makes /etc/ortam no earlier than here.
    install -d -m 0755 "$ETC"
    temp_next_to "$INSTALLED"
    tmp=$TMP
    printf '%s\n' "$content" >"$tmp"
    chmod 0644 "$tmp"
    sync "$tmp"
    mv -f "$tmp" "$INSTALLED"
    sync "$ETC"
}
note_installing() { SOURCES+=("$1") INSTALLING+=("$2"); }
# <part>'s setup finished: its services were restarted with this release's files (on a restored
# database, Control is left stopped and its setup not finished).
record_with() {
    # shellcheck disable=SC2046 # the parts, one word each
    write_record $(recorded_parts) "$1"
}

# Stops at <part>, whose settings are missing, if its setup finished or it left traces.
without_settings() {
    if recorded_part "$1"; then
        die "the settings of $1 are missing, and its setup finished (its services read them): put them back first"
    elif part_traces "$1"; then
        die "the services of $1 are enabled or running, or the node's identity is there, without its settings: see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match"
    fi
}

# Stops, before setup of <part> writes anything, unless this machine's files may become this
# release's. The release must have every file. The other part may not have finished, run, or be
# enrolled, without its settings (its services would go on as files are put under them). A machine where something
# is set up (a part's settings, a finished part, traces of one) must be this release: its record
# names it, and every file of the set there is this release's. On a machine where nothing is (a
# first setup that stopped early, from another release, say), the files and record left are
# removed: they belong to nothing, and this setup installs its own, also when run again.
machine_takes_this_release() {
    local release recorded part set_up=0
    every_file release_has
    for part in control node; do
        if [ "$part" != "$1" ] && ! part_present "$part"; then without_settings "$part"; fi
        if part_present "$part" || recorded_part "$part" || part_traces "$part"; then set_up=1; fi
    done
    if [ "$set_up" = 0 ]; then
        every_file remove_left_file
        rm -f "${INSTALLED:?}"
        return 0
    fi
    release=$(<"$RELEASE/VERSION")
    if record_whole; then
        recorded=$(record_value release)
        [ "$recorded" = "$release" ] ||
            die "this machine is release $recorded ($INSTALLED), this is $release: if an upgrade to this release was interrupted, or to move the machine to it, run sudo deploy/setup.sh upgrade from this release; otherwise run setup.sh from release $recorded"
    fi
    DIFFERING=()
    every_file note_differing
    [ ${#DIFFERING[@]} = 0 ] || record_whole ||
        die "these files are not this release's: ${DIFFERING[*]}, and the record of the machine's release is missing or cut short: see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match (the record lost, or cut short)"
    [ ${#DIFFERING[@]} = 0 ] ||
        die "these files are not this release's: ${DIFFERING[*]}. If an upgrade was interrupted, run sudo deploy/setup.sh upgrade from the release you were upgrading to. If you changed a file yourself, remove it so setup puts back the release's copy, and make local changes with a systemd drop-in (systemctl edit) instead"
}
note_differing() {
    if { [ -e "$2" ] || [ -L "$2" ]; } && ! cmp -s "$1" "$2"; then DIFFERING+=("$2"); fi
}
remove_left_file() {
    if [ -e "$2" ] || [ -L "$2" ]; then
        rm -f -- "$2"
        echo "   removed $2, which nothing on this machine was set up with"
    fi
}

# Installs this release's files that are missing (the others are this release's) for the setup
# of <part>. First the record: <part> is not finished from here until its setup restarted its
# services with these files and finished; nor is the other part when files of it are missing, as
# its services are not restarted with them here, until its own setup runs. A run that stops on
# the way leaves both so.
install_release() {
    local other part kept=()
    case "$1" in control) other=node ;; node) other=control ;; esac
    MISSING=()
    each_file "$other" note_missing
    if [ ${#MISSING[@]} -gt 0 ] && { part_present "$other" || recorded_part "$other"; }; then
        echo "   files of the $other are missing: run setup.sh $other after this, to restart it with them"
    fi
    for part in $(recorded_parts); do
        if [ "$part" != "$1" ] && { [ "$part" != "$other" ] || [ ${#MISSING[@]} = 0 ]; }; then kept+=("$part"); fi
    done
    write_record "${kept[@]}"
    every_file install_missing
}
note_missing() { if [ ! -e "$2" ]; then MISSING+=("$2"); fi; }
install_missing() { if [ ! -e "$2" ]; then put "$2" "$3" <"$1"; fi; }

# Stops <unit>. One whose file is gone and that does not run (after a reboot, say) systemd no
# longer has, and refuses to stop: nothing to do, upgrade puts the file back. One whose file is
# gone while it runs is still stopped.
stop_unit() {
    if [ "$(systemctl show -p LoadState --value "$1")" = not-found ]; then
        case "$(systemctl show -p ActiveState --value "$1")" in inactive | failed) return 0 ;; esac
    fi
    systemctl stop "$1"
}

# The port ortam-node listens on for Control: its --listen.
node_port() {
    local listen
    listen=$(env_value "$NODE_ENV" ORTAM_NODE_ARGS | grep -oP -- '(?:^|\s)--listen(=|\s+)\K\S+') ||
        listen=0.0.0.0:$NODE_PORT
    echo "${listen##*:}"
}

# ===================================== Upgrade =====================================
# The whole machine at once: every part that is set up, Control first (an upgraded Control serves
# the nodes of the release before, upgrade.md), each part's files put in place while its services
# are stopped, and the record written last, once all of it worked. A run that stops leaves the
# record of the release before, and upgrade from the same release goes on from where it stopped.

# The Sandboxes and their Executions run on while Control is away.
upgrade_control() {
    step "Control"
    # Not put on one address here: nothing on this machine says which one every server reaches.
    local listen
    listen=$(unset ORTAM_CONTROL_ARGS; control_env && control_setting --internal-listen "127.0.0.1:$INTERNAL_PORT")
    listen=${listen//[\"\']/}
    internal_listener_bound ||
        on_every_address "Control's internal listener" "${listen##*:}" \
            "setup does not move it, as nothing on this machine says which address every server reaches it at; docs/operations/expose-control.md, The internal listeners on one address, says how"
    stop_unit ortam-control.service
    each_file shared install_file
    each_file control install_file
    systemctl daemon-reload
    systemctl start ortam-control.service
    wait_for_api
    restart_backups
}

# The backup timer, and a backup that runs now (under the unit as it was), started again.
restart_backups() {
    systemctl restart ortam-backup-full.timer
    systemctl try-restart ortam-backup@full.service
}

# Then the node of this server; its Sandboxes' VMs run on in units of their own. ortam-resume,
# never down for longer than its restart, starts again before the node, which does not start
# until it has ended any hold a stopped node left (ADR 0025, point 6).
upgrade_node() {
    step "node"
    node_listen_on_enrolled_address
    node_services_down
    # ortam-resume runs on until the files are in place: a node stopped during a cut leaves a hold
    # that it ends after a second (ADR 0025, point 6), and a run that stops here leaves it running.
    each_file node install_file
    systemctl daemon-reload
    node_services_up
    echo "   ortam-resume@$VG, ortam-node and ortam-ssh run this release"
}

# A node whose RPC listener is on every address (as setup put it before) is put on the address it
# is enrolled at, where Control calls it, when that is an IPv4 address of this machine; one on an
# address of its own is left as it is. Asked with this release's ortam-node, before the node stops.
node_listen_on_enrolled_address() {
    local args id url port narrowed
    args=$(env_value "$NODE_ENV" ORTAM_NODE_ARGS)
    grep -qP -- '(?:^|\s)--listen(=|\s+)0\.0\.0\.0:' <<<"$args" || return 0
    port=$(grep -oP -- '(?:^|\s)--listen(=|\s+)0\.0\.0\.0:\K[0-9]+' <<<"$args") || port=""
    if [ -z "$port" ]; then
        on_every_address ortam-node "?" "$NODE_ENV names no port in --listen"
        return 0
    fi
    id=$(grep -oP -- '(?:^|\s)--node-id(=|\s+)\K\S+' <<<"$args") || id=""
    url=$(grep -oP -- '(?:^|\s)--control-url(=|\s+)\K\S+' <<<"$args") || url=""
    if [ -z "$id" ] || [ -z "$url" ]; then
        on_every_address ortam-node "$port" "$NODE_ENV names no --node-id or --control-url to ask Control with"
        return 0
    fi
    enrolled_host "$RELEASE/bin/ortam-node" "$id" "$url" "$port"
    [ -n "$ENROLLED_HOST" ] || return 0
    # A statement of its own, so that a file that cannot be read stops setup.
    narrowed=$(sed -E "/^ORTAM_NODE_ARGS=/s/(^ORTAM_NODE_ARGS=[\"']?|[[:space:]])--listen(=|[[:space:]]+)0\.0\.0\.0:/\1--listen\2$ENROLLED_HOST:/" "$NODE_ENV")
    if [ "$narrowed" = "$(<"$NODE_ENV")" ]; then
        on_every_address ortam-node "$port" "setup could not change --listen in $NODE_ENV; change it to $ENROLLED_HOST:$port there"
        return 0
    fi
    # Not in a pipe, so that put's temporary file is in this shell's CLEANUP.
    put "$NODE_ENV" 0644 <<<"$narrowed"
}

node_services_down() {
    stop_unit ortam-ssh.service
    stop_unit ortam-node.service
}

# ortam-resume restarted first: it resumes a disk the node left suspended, whatever the node does.
# Then the node, which listens once it has started and writes the SSH host certificate after its
# first heartbeat, and ortam-ssh, which needs that certificate.
node_services_up() {
    local port deadline
    systemctl restart "ortam-resume@$VG.service"
    systemctl start ortam-node.service
    port=$(node_port)
    deadline=$((SECONDS + 120))
    until [ -n "$(ss -Hltn "sport = :$port")" ]; do
        [ "$SECONDS" -lt "$deadline" ] || die "ortam-node does not listen on port $port two minutes after its start: journalctl -u ortam-node"
        sleep 1
    done
    deadline=$((SECONDS + 60))
    until [ -s "$SSH_HOST_KEY-cert.pub" ]; do
        [ "$SECONDS" -lt "$deadline" ] || die "ortam-node did not reach Control within a minute: journalctl -u ortam-node"
        sleep 1
    done
    systemctl start ortam-ssh.service
}

# The udev rule of the node's group as this release's host-prepare.sh writes it, which the node
# checks. Not in a pipe, so that put's temporary file is in this shell's CLEANUP.
upgrade_udev_rule() {
    local rule
    rule=$(udev_rule "$VG")
    put "$(udev_rule_file)" 644 <<<"$rule"
    udev_rule_apply
}

upgrade_main() {
    [ $# = 0 ] || usage
    preflight
    lock
    local recorded part control=0 node=0
    # Nothing is stopped before these refusals.
    if ! record_whole; then
        [ ! -e "$INSTALLED" ] ||
            die "this machine's record ($INSTALLED) is cut short: see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match"
        part_present control || part_present node ||
            die "this machine has no record of its release ($INSTALLED): set it up with setup.sh control or setup.sh node (docs/operations/install.md)"
        die "this machine has no record of its release ($INSTALLED): see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match"
    fi
    recorded=$(record_value release)
    # The parts set up and the parts whose setup finished are the same.
    for part in control node; do
        if part_present "$part"; then
            recorded_part "$part" ||
                die "the setup of $part on this machine did not finish: finish it with setup.sh $part from release $recorded first, or give it up (docs/operations/upgrade.md, When ortam-doctor finds a release that does not match)"
        else
            without_settings "$part"
        fi
    done
    if part_present control; then control=1; fi
    if part_present node; then node=1; fi
    [ "$control$node" != 00 ] ||
        die "no part's setup finished on this machine (release $recorded): set it up with setup.sh control or setup.sh node (docs/operations/install.md)"
    every_file release_has
    if [ "$node" = 1 ]; then read_node_env; fi
    if [ "$control" = 1 ]; then
        # Upgrades go forward only: this release's ortam-control must take the database as it is
        # or migrate it; anything else stops here (docs/operations/upgrade.md).
        schema_answer
        case "$SCHEMA_ANSWER" in
            current:* | older:*) ;;
            *) die "$SCHEMA_ANSWER" ;;
        esac
    fi
    if [ "$node" = 1 ]; then
        step "host"
        OLD_UDEV_RULE_WARNS=1 host_checks "$NODE_TAP_BASE" "$((NODE_TAP_BASE + VM_SLOTS_PER_NODE - 1))"
        [ "$FAILED" = 0 ] ||
            die "this server does not meet what this release needs: do what the failed checks say (sudo deploy/host-prepare.sh, with the --vg and --vm-slots it was prepared with), then upgrade again"
        # The last refusal has passed.
        upgrade_udev_rule
    fi
    # The files of a part this machine does not run are put in place with nothing to stop.
    if [ "$control" = 1 ]; then
        upgrade_control
    else
        each_file shared install_file
        each_file control install_file
    fi
    if [ "$node" = 1 ]; then
        upgrade_node
    else
        each_file node install_file
        systemctl daemon-reload
    fi
    # shellcheck disable=SC2046 # the parts, one word each
    write_record $(recorded_parts)
    finish
    say_again
    echo
    echo "This machine runs release $(cat "$RELEASE/VERSION")."
}

# Sourced by its tests; run as setup otherwise.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    case "${1:-}" in
        control) shift; control_main "$@" ;;
        node) shift; node_main "$@" ;;
        upgrade) shift; upgrade_main "$@" ;;
        *) usage ;;
    esac
fi
