Published measurement scope
===========================
All packets were generated between the four lab containers. The published
data contain no captured real-user traffic. Large full PCAPs and per-request
logs remain in the local runtime evidence; they are not committed to Git.

evaluation-summary.json: pooled metrics and all 50 held-out trial summaries.
cohort-features.json: all eligible/excluded cohorts and independent labels;
tests/reproduce_analysis.py verifies pooled confusion counts from this file.
condition-summary.json/.csv: five repetitions per declared condition.
frozen-model.json: calibration grid and selection; never retuned on held-out data.
schedule.json: declared randomized order and seeds.
capture-quality.json: completion, timestamp and kernel-drop evidence per trial.
overhead-summary.json: three matched capture-only controls, CPU seconds and RSS.
sensitivity-summary.json: fixed-model replay at 1 s and 5 s horizons.
descriptive-pr-grid.json: held-out descriptive grid, not a new selected model.
native-assessment.json: four-goal checkwork result from the December study.
final-validation.json: scoped clean build, restart, test and instance records.
clean-checkout-validation.json: later fresh-clone build, grading and demo result.
defense-trials.json: five reference-rule trials and three unfinished or flawed rules.
demonstration-summary.json: live alert, block counter, HTTP and cleanup checks.
parameterization-provenance.json: evaluated and final release instances/bounds.
study-parameter.config: exact bounds used by the completed traffic study.
impairment-backend-provenance.json: corrected checksum backend and invalid runs.
environment.json: host kernel, Docker and base-image identity.
evaluated-source-hashes.json: four core generator/observer scripts used by all trials.
example.pcap: at most 1000 illustrative generated packets, not a complete trial.
example-context.json: parent trace hash and scope of that small excerpt.

Null metric denominators mean N/A. Trial repetitions, rather than adjacent
cohorts, are the repeated experimental units. Seed variation controls SYN
ports/sequences and impairment loss where applicable; the offered benign
schedule is deterministic. A configured target delay/rate is not a measured one.
