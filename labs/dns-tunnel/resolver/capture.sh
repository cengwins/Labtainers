#!/bin/bash
#
# capture.sh - cut a time window out of the resolver's live query log.
#
#   capture.sh start        remember where /var/log/named/queries.log ends now
#   capture.sh save DIR     copy every query logged since "start" to DIR/queries.log
#
# The copy is byte-for-byte: nothing is filtered or labelled. Run the detector
# on DIR/queries.log afterwards (see the lab manual).
set -eu
LOG=/var/log/named/queries.log
MARK="$HOME/.capture-mark"

case "${1:-}" in
    start)
        echo "$(stat -c '%i %s' "$LOG")" > "$MARK"
        echo "capture started at $(date -u +%H:%M:%S) UTC"
        ;;
    save)
        [ -n "${2:-}" ] || { echo "usage: $0 save DIR"; exit 1; }
        [ -f "$MARK" ] || { echo "run '$0 start' first"; exit 1; }
        [ ! -e "$2" ] || { echo "$2 exists: choose a new directory"; exit 1; }
        read -r inode offset < "$MARK"
        if [ "$(stat -c %i "$LOG")" != "$inode" ]; then
            echo "the query log was rotated since 'start': run '$0 start' again"; exit 1
        fi
        mkdir -p "$2"
        tail -c +$((offset + 1)) "$LOG" > "$2/queries.log"
        echo "saved $(wc -l < "$2/queries.log") queries to $2/queries.log"
        ;;
    *)
        sed -n '3,9p' "$0"; exit 1 ;;
esac
