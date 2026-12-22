# SYN detection with recorded TCP intervals

Ertuğrul Kalmaz, Ata Yalçın

This companion exercise uses 5,170 scored one-second intervals from the 50 original test trials. It evaluates detection decisions on recorded evidence. The original four-container study and its live grading results are documented separately in [the report](../synflood-detection/docs/technical-report.pdf). This companion has different grading objectives.

## Student guide

A registration surge can resemble abnormal TCP activity. Compare the cost of alerting on connection rate alone with checking how many attempts finish. The archive and analyst share a private network and a Labtainers-assigned HTTP port. Only a local HTTP transfer occurs. Rows contain distinct starts, completions, resets and the reference label. The analyst uses the label only for scoring.

On a configured course Labtainers host with Docker, point LABTAINER_DIR at this checkout. Use the student directory and its bin commands. This headless exercise opens no desktop terminals. Run these commands from the host.

```sh
cd "$LABTAINER_DIR/scripts/labtainer-student"
./bin/rebuild syn-review
docker exec -d -u ubuntu syn-review.archive.student python3 /home/ubuntu/.local/bin/serve.py
docker exec -u ubuntu syn-review.analyst.student python3 /home/ubuntu/.local/bin/review.py
```

Read the three confusion matrices. TP counts correctly identified attack seconds, FN missed attack seconds, FP incorrect alerts and TN correctly classified benign seconds. Identify the baseline FN, handshake TP, lower-threshold FP and handshake TN in that order. Replace the four placeholders with your counts.

```sh
docker exec -u ubuntu syn-review.analyst.student python3 /home/ubuntu/.local/bin/submit.py BASE_FN HAND_TP LOWER_FP HAND_TN
./bin/checkwork syn-review
```

Which rules meet a 5% false-positive limit? Explain why recall and episode coverage can differ. If the archive connection fails, check the server process and compare /etc/review-port in both containers. Start the archive once per fresh session.

## Provenance

The interval data are a projection of included rows in ../synflood-detection/data/cohort-features.json. The framework and base3 Dockerfile pattern come from cengwins/Labtainers. OpenAI Codex assisted in development. See the [instructor notes](INSTRUCTOR.md) for the scoring key and limits.
