Source: ~/labtainer_xfer/slowloris-detect/student_at_example.com.slowloris-detect.lab
Collected 2026-12-16 by checkwork for student@example.com. Labtainers wrote
that archive itself and graded it in the same invocation. All five goals
were yes under the current markers, including MITIGATION_VERIFIED.

Host: macOS, Docker Desktop, linux/amd64 images. The image rebuild used
GNU tar 1.35. Starting the lab still used the local Docker Desktop stderr
filter and the terminal stubs, so this is not a Linux course-host sign-off.

The HAProxy home config in this archive is the generated file: bind 18085,
leastconn, two backends. The first startup attempt aborted because the
safety check named the parameter tokens, and Labtainers replaced those
names with the live values. The check now requires a numeric bind. The
process was listening before checkwork collected this file.

These copies were taken from that graded archive. A later HAProxy image
rebuild rewrote the file in ~/labtainer_xfer, so this directory is the
record of what checkwork graded.
