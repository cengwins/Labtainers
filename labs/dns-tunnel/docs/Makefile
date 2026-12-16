PYTHON ?= python3
# Requires ReportLab and DejaVu Sans. Set CENG519_FONT_DIR for a custom font path.

.PHONY: all
all: dns-tunnel.pdf ../submission/instructor-guide.pdf

dns-tunnel.pdf: student-guide.md build_pdf.py
	$(PYTHON) build_pdf.py $< $@ 'Student lab manual'

../submission/instructor-guide.pdf: ../instructor-guide.md build_pdf.py
	$(PYTHON) build_pdf.py $< $@ 'Instructor guide'
