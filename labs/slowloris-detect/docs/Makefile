# Install ../eval/requirements.txt into an active virtual environment.
PYTHON ?= python3
PDFS := report.pdf slowloris-detect.pdf instructor-guide.pdf
export PYTHONDONTWRITEBYTECODE = 1

.PHONY: all figures pdfs slides clean
all: pdfs slides
pdfs: $(PDFS)

figures:
	$(PYTHON) ../eval/build_figures.py

report.pdf: report.tex figures
slowloris-detect.pdf: slowloris-detect.tex header.tex
instructor-guide.pdf: instructor-guide.md

$(PDFS): gen_pdfs.py Makefile
	$(PYTHON) gen_pdfs.py $@

slides: figures slides.md build_presentation.py
	@$(PYTHON) build_presentation.py

clean:
	rm -fr auto
	rm -f *.aux *.log *.out *.toc
