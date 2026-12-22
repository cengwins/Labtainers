#!/bin/sh
# The framework invokes this hook once per container after unpacking all ZIPs.
case "$2" in
    */ebpf-network-intrusion-detection.orchestrator.student)
        exec python3 -IB "$1/.local/instr_config/assess.py" "$1/$2" ;;
esac
