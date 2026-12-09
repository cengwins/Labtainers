# CENG519 DNS tunneling detection lab

The lab runs a real DNS tunnel (client on `victim`, server on `evil-ns`) through a BIND resolver. Students capture a window of the resolver's live query log, detect the tunnel, block its domain with a Response Policy Zone, and verify that ordinary DNS still works.

- [Student manual](../docs/dns-tunnel.pdf)
- [Instructor guide and demonstration procedure](instructor-guide.pdf)
- [Technical report](technical-report.pdf)
- [Live evaluation: commands, method and data](../eval/README.md), results in [`eval/live-results`](../eval/live-results/README.md)
- [Labtainers grading fixtures](../../../testsets/labs/dns-tunnel/README.md)

Run `rebuild dns-tunnel` in a configured Labtainers environment. The PDF sources and build rules are in the lab's `docs/` and `submission/` directories. To rebuild them, install ReportLab and DejaVu Sans, then run `make -C labs/dns-tunnel/docs` from the checkout.
