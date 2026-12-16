# CENG519 DNS tunneling detection lab

The lab runs a real DNS tunnel (client on `victim`, server on `evil-ns`) through a BIND resolver. Students capture a window of the resolver's live query log, detect the tunnel, block its domain with a Response Policy Zone, and verify that ordinary DNS still works.

- [Student manual](../docs/dns-tunnel.pdf)
- [Instructor guide and demonstration procedure](instructor-guide.pdf)
- [Evaluation scripts, archived results and reproduction instructions](../eval/README.md)
- [Labtainers grading fixtures](../../../testsets/labs/dns-tunnel/README.md)

Run `rebuild dns-tunnel` in a configured Labtainers environment.

To rebuild the student manual and instructor guide, install
ReportLab and DejaVu Sans, then run `make -C labs/dns-tunnel/docs`.

The final report and presentation are packaged separately in the course deliverables.
