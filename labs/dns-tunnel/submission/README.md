# CENG519 DNS tunneling detection lab

The lab uses synthetic DNS query logs for detection and live fixed DNS probes to demonstrate response policy.

- [Student manual](../docs/dns-tunnel.pdf)
- [Instructor guide and demonstration procedure](instructor-guide.pdf)
- [Seven-page technical report](technical-report.pdf)
- [Evaluation instructions and experimental data](../eval/README.md)
- [Labtainers grading fixtures](../../../testsets/labs/dns-tunnel/README.md)

Run `rebuild dns-tunnel` in a configured Labtainers environment. The PDF sources and build rules are in the lab's `docs/` and `submission/` directories. To rebuild them, install ReportLab and DejaVu Sans, then run `make -C labs/dns-tunnel/docs` from the checkout.
