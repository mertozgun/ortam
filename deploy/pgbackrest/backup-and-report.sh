#!/bin/sh
# One backup of the Ortam Control database, reported to Control.
#
#   backup-and-report.sh full|diff|incr
#
# Runs the pgBackRest backup, reads from the repository when the oldest backup it still keeps
# was started, and tells Control both: that a backup succeeded, and how far back the backups
# reach. Control deletes unreferenced storage objects only if they were unreferenced before
# that time, so no backup you can still restore points at a deleted object. If any step fails
# nothing is reported, and Control pauses that cleanup once the last report is two days old.
#
# Setup installs it as /usr/local/sbin/ortam-backup, run as root by ortam-backup@.service
# (deploy/systemd/). Needs pgbackrest, jq and ortam-control, which reads its database URL from
# its default file, /etc/ortam/control/database.url.
set -eu

type=${1:?usage: backup-and-report.sh full|diff|incr}
stanza=ortam

runuser -u postgres -- pgbackrest --stanza="$stanza" --type="$type" backup

# The backup just taken may have expired older ones, so the repository is read after it.
oldest=$(runuser -u postgres -- pgbackrest --stanza="$stanza" --output=json info |
    jq -e '[.[0].backup[].timestamp.start] | min')

runuser -u ortam-control -- ortam-control report-backup-ok --oldest-backup-start "$oldest"
