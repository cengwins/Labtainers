# Evaluation records

## Rebuild and verify offline

Use a complete Labtainers checkout (the checks import its parsers) and
Python 3.9 or newer in a virtual environment outside the submission.
Install Make and either DejaVu Sans, Liberation Sans or Arial, including
the bold face. From `labs/slowloris-detect`:

```sh
python3 -m pip install -r eval/requirements.txt
make -B -C docs all
bash eval/verify_local.sh
python3 eval/verify_package.py
```

The first build uses Pillow to render labeled PNGs, PyMuPDF for the report
and manuals, and python-pptx and fpdf2 for the deck and audience PDF.
The renderer handles the TeX and Markdown subset used here; no TeX install
is required. `parse` and the Python `docker` package are framework imports.
The offline checks do not need a running daemon. The separate optional
benign proxy check is described in `PROXY_HEALTH.md`.

`verify_package.py` checks the Git-visible lab in a temporary tree, with
the framework's committed student helper instead of the local Mac patch.
It does not stage files. A clean copy of candidate files is not a clean
course VM; see `VERIFY_LINUX.md` for the distinction.

## Measurement provenance

`results.csv` is produced by `simulate.py`. It is a model. It is not a
measurement and it is not cited as one.

`results_docker.csv` retains during-phase success rates and seeded
detection delay from the 22 December Docker run. Recovery counts were not
kept. Blank detection fields mean the value was not remeasured. They do
not mean zero. The previous CSV is
`results_docker_retained_before_delay_sweep.csv`.

`results_fp.csv` retains four Docker false-positive conditions on one
benign address.

`results_haproxy.csv` retains three probe comparisons for two backends at
N=80. The backend row is `mod_reqtimeout`. The edge row is a stick-table.
Neither row is `detector.py`.

`results_haproxy_detector.csv` retains a later run of `detector.py` on
both backends. HAProxy presented `172.25.3.1` as the client address.

`saved/labtainer-2026-12-16/` supplies the availability figure and the
positive grading fixture. The victim summary, not the empty monitor copy,
records a seeded delay of 4.0 s and FP/(FP+TN) of 0/1 source.
`saved/labtainer-2026-12-08/` is the historical partial recovery case,
with a manually assembled archive and the previous marker. The grade
reports belong to the rules in use at collection time.

To rehearse the analysis locally, from the lab directory:

```sh
saved=eval/saved/labtainer-2026-12-16/slowloris-detect
python3 monitor/analyze.py --benign "$saved.benign-gen.student-benign.log" \
  --detector "$saved.victim.student-detector.summary" \
  --attack "$saved.attacker.student-slowloris.log"
```

`labtainer_grade_check.py` runs the executable pregrade hook in temporary
directories, then the framework result parser and Boolean goal evaluator.
It checks failed retries, missing or inconsistent records, class sample
sizes, timing and independent credit for degradation before recovery.
The parameter test uses framework-derived email seeds, not literal emails.

Only the six named historical `.log` files are exempt from the repository's
log ignore rule. Do not commit new raw logs, transfer archives, packet
captures or the contents of `eval/runs/`.
