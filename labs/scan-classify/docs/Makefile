all: scan-classify.pdf instructor-guide.pdf

scan-classify.pdf: scan-classify.tex topology.pdf
	pdflatex -interaction=nonstopmode scan-classify
	pdflatex -interaction=nonstopmode scan-classify

instructor-guide.pdf: instructor-guide.tex topology.pdf
	pdflatex -interaction=nonstopmode instructor-guide
	pdflatex -interaction=nonstopmode instructor-guide

clean:
	rm -f *.aux *.log *.out *.toc
