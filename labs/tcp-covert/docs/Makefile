DOCS = tcp-covert instructor-guide technical-report
PDFS = $(DOCS:=.pdf)

all: $(PDFS)

%.pdf: %.tex
	pdflatex -interaction=nonstopmode $< > /dev/null 2>&1; \
	pdflatex -interaction=nonstopmode $< > /dev/null 2>&1

clean:
	rm -f *.aux *.log *.out *.toc

.PHONY: all clean

