import sys
from pathlib import Path
if len(sys.argv)!=5 or not all(x.isdecimal() for x in sys.argv[1:]):
    raise SystemExit("Supply baseline FN, handshake TP, lower threshold FP, handshake TN")
out=Path.home()/'.local/result/answers.txt'
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(' '.join(sys.argv[1:])+'\n')
