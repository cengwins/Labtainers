#!/bin/bash
cd /home/admin 2>/dev/null
chmod +x detector.py analyze.py sweep_eval.py rl_env.py test_covert.py run_detector.sh 2>/dev/null
chmod +x experiments/run_experiment.sh 2>/dev/null
touch /var/log/covert_detector.log 2>/dev/null
exit 0
