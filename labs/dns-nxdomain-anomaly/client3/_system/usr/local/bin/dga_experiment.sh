#!/bin/bash
# Experiment driver for the evaluation (run on client3 as ubuntu).
# Stops the DGA service and replays the malware at several speeds and in
# both name modes. Each run is framed by two marker lookups
#   nxlab-exp-<run>-start.lab / nxlab-exp-<run>-end.lab
# so nx_eval.py on the resolver or the router can cut the DNS log into runs.
# The runs use other DGA seeds than the real infection, so none of them can
# find the C2 name.
#
#   dga_experiment.sh            all runs (about 21 minutes)
#   dga_experiment.sh r2 ramp    only the named runs
#
# Leave the detector off (or without --respond) while this runs, and make
# sure client3 is not quarantined: sudo mitigate.sh list on both hosts.

conf=/etc/nxlab/lab.conf
resolver=$(awk -F= '$1 == "RESOLVER" {print $2}' "$conf")
resolver=${resolver:-172.30.20.10}
log=/home/ubuntu/logs/experiment_dga.log
gap=30

# name  seconds  dga_client options
runs() {
    cat <<RUNS
r2 240 --rate 2 --seed 11001
r10 180 --rate 10 --seed 11002
r30 120 --rate 30 --seed 11003
r60 120 --rate 60 --seed 11004
dict30 120 --rate 30 --mode dictionary --seed 11005
ramp 360 --rate 2 --ramp-to 60 --ramp-minutes 6 --seed 11006
RUNS
}

mark() {
    dig @"$resolver" +time=2 +tries=1 +short "nxlab-exp-$1-$2.lab" < /dev/null > /dev/null
    echo "$(date +%s) $1 $2" | tee -a /home/ubuntu/logs/experiment.log
}

if systemctl is-active --quiet dga; then
    echo "Stopping the DGA service for the experiment (sudo)."
    sudo systemctl stop dga || exit 1
fi
mkdir -p /home/ubuntu/logs

wanted=" $* "
runs | while read -r name seconds options; do
    if [ "$#" -gt 0 ] && [[ "$wanted" != *" $name "* ]]; then
        continue
    fi
    mark "$name" start
    # shellcheck disable=SC2086
    timeout "$seconds" python3 /usr/local/bin/dga_client.py $options --delay 0 \
        --keep-alive no --server "$resolver" --log "$log" < /dev/null
    mark "$name" end
    sleep "$gap"
done
echo "Done. On the resolver (or router): nx_eval.py"
