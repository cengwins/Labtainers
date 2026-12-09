PYTHON ?= python3
# Requires ReportLab and DejaVu Sans. Set CENG519_FONT_DIR for a custom font path.

.PHONY: all
all: dns-tunnel.pdf ../submission/instructor-guide.pdf ../submission/technical-report.pdf

dns-tunnel.pdf: student-guide.md build_pdf.py
	$(PYTHON) build_pdf.py $< $@ 'Student lab manual'

../submission/instructor-guide.pdf: ../instructor-guide.md build_pdf.py
	$(PYTHON) build_pdf.py $< $@ 'Instructor guide'

../submission/technical-report.pdf: ../submission/technical-report.md build_pdf.py ../eval/live-results/summary.csv ../eval/live-results/leak-summary.csv
	$(PYTHON) build_pdf.py $< $@ 'Technical report'
