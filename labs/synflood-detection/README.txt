SYN flood detection laboratory
===============================

A four-container Labtainers experiment comparing connection rate with TCP
handshake outcomes. Source, Dockerfiles, initialization, shared instance
configuration, five native goals, tests, reusable guides and measurements
are contained in this directory. No manual route repair is part of startup.

Start on a prepared Linux Labtainers host:
  cd "$LABTAINER_DIR/scripts/labtainer-student"
  rebuild synflood-detection
Follow docs/student-guide.pdf. The instructor reference is separate at
docs/instructor-guide.pdf. docs/read_first.txt lists the main commands.

Measured study: 10 calibration + 50 held-out trials, 120 s workload each.
Calibrated thresholds are given in the instructor guide and technical report.
Held-out recall: rate-only 66.67%; enhanced 96.31%.
Held-out FPR: rate-only 0.00%; enhanced 0.00%.
These are pooled eligible-cohort values, not independent-trial confidence
estimates. Read condition-level results, episode misses and limitations.

The December study validation included 45 source tests, a clean scoped rebuild,
native missing/forged-evidence rejection, four passing native goals at that time, a live
defense demonstration and normal framework stop/start. The base image and
Docker layer cache were retained for that project build. A later no-cache
build from a fresh clone on another host passed all five native goals; see
data/clean-checkout-validation.json.

Artifacts
  docs/milestone1-proposal.pdf    Historical 2-3 page proposal
  docs/milestone2-progress.pdf    2-4 page prototype progress report
  docs/milestone3-summary.pdf     3-5 page final technical summary
  docs/technical-report.pdf       6-10 page academic technical report
  docs/student-guide.pdf          Investigation without reference answers
  docs/instructor-guide.pdf       Reference workflow, assessment and limits
  docs/synflood-beamer.pdf         Current presentation
  docs/SYN-Flood-Detection.pptx    Earlier editable deck, without the defense task
  docs/BUILDING.txt               LaTeX and analysis reproduction
  docs/DEMO_RUNBOOK.txt            Live demonstration steps
  data/                          Compact study records and generated trace slice
  tests/                         Controllers, analysis, assessment and test suite

Limits include finite-horizon ambiguity, dilution by completed legitimate
traffic, one shared-kernel host, one attack source and a userspace impairment
backend. Privileged containers are not a security boundary. No arbitrary
external target or spoofing option is provided by the generators.

See ACKNOWLEDGMENTS.txt for framework, protocol, template and preparation
sources. Authors: Ertuğrul Kalmaz and Ata Yalçın.
