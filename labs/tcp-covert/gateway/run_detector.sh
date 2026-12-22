#!/bin/bash
# Convenience wrapper for the detector.  Arguments pass through, e.g.:
#   ./run_detector.sh --mitigate
cd "$(dirname "$0")"
exec sudo python3 ./detector.py "$@"
