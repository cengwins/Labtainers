/* The only owner of the SOCK_OPS link. Send one line per record to the
 * Python agent. Closing this process also detaches an unpinned link. */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "stream.h"

static volatile sig_atomic_t stopping;

static void stop(int signal_number)
{
    stopping = 1;
}

static int receive(void *context, void *data, size_t size)
{
    const struct record *r = data;
    if (size != sizeof(*r) || r->reserved != 0)
        return -1;
    int n = printf("event %llu %llu %llu %llu %llu %c %u %u\n", r->sequence,
                   r->elapsed_ns, r->latest, r->incoming, r->outgoing,
                   r->direction, r->expired, r->alert);
    return n < 0 ? -1 : 0;
}

static int monitor(struct ring_buffer *ring, int totals, const char *path, ino_t inode)
{
    pid_t agent = getppid();
    __u32 key = 0;
    struct stream_counts counts;
    while (!stopping) {
        /* Wake even on idle nodes to detect a vanished owner or service. */
        int n = ring_buffer__poll(ring, 1000);
        if (stopping)
            break;
        struct stat current;
        if (n < 0 || agent == 1 || getppid() != agent || stat(path, &current) ||
            current.st_ino != inode || bpf_map_lookup_elem(totals, &key, &counts))
            return -1;
        if (counts.lost)
            break;  /* End this incomplete attachment and let systemd restart. */
        /* During the client's quiet finish we can account for the stream
         * without detaching. A timeout alone cannot prove completeness. */
        if (n == 0) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now))
                return -1;
            __u64 stamp = (__u64)now.tv_sec * 1000000000ULL + now.tv_nsec;
            if (printf("idle %llu %llu %llu\n", stamp, counts.observed, counts.lost) < 0)
                return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    setvbuf(stdout, NULL, _IOLBF, 0);

    int group = open(argv[2], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat target;
    if (group < 0 || fstat(group, &target))
        return 1;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj) || bpf_object__load(obj))
        return 1;
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "observe_tcp");
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int totals = bpf_object__find_map_fd_by_name(obj, "totals");
    if (!prog || events < 0 || totals < 0)
        return 1;
    struct ring_buffer *ring = ring_buffer__new(events, receive, NULL, NULL);
    if (!ring || libbpf_get_error(ring))
        return 1;

    int link = bpf_link_create(bpf_program__fd(prog), group, BPF_CGROUP_SOCK_OPS, NULL);
    if (link < 0) {
        perror("bpf_link_create");
        return 1;
    }
    printf("link %d\n", link);
    int status = monitor(ring, totals, argv[2], target.st_ino);

    /* Stop publication before reading any remaining records and totals. */
    __u32 key = 0;
    struct stream_counts counts;
    if (close(link) || status || ring_buffer__consume(ring) < 0 ||
        bpf_map_lookup_elem(totals, &key, &counts))
        return 1;
    printf("end %llu %llu\n", counts.observed, counts.lost);
    ring_buffer__free(ring);
    bpf_object__close(obj);
    close(group);
    return counts.lost ? 1 : 0;
}
