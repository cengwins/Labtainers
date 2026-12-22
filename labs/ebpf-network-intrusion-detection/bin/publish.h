/* Ubuntu 20.04's linux/bpf.h predates this map. Value 27 is the stable
 * BPF_MAP_TYPE_RINGBUF enum in include/uapi/linux/bpf.h since Linux 5.8. */
enum { LAB_RINGBUF_TYPE = 27 };

struct {
    __uint(type, LAB_RINGBUF_TYPE);
    __uint(max_entries, 64 * 1024);
} events SEC(".maps");

/* A full ring cannot carry its own loss notification. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct stream_counts);
} totals SEC(".maps");

/* Call after unlocking. The sequence preserves the order of window updates
 * even when two CPUs publish in the opposite order. */
static __always_inline void publish(__u64 sequence, const struct observation *event)
{
    __u32 key = 0;
    struct stream_counts *counts = bpf_map_lookup_elem(&totals, &key);
    if (!counts)
        return;

    struct record row = {
        .sequence = sequence,
        .elapsed_ns = event->elapsed_ns,
        .latest = event->latest,
        .incoming = event->incoming,
        .outgoing = event->outgoing,
        .direction = event->direction,
        .expired = event->expired,
        .alert = event->alert,
    };
    __sync_fetch_and_add(&counts->observed, 1);
    if (bpf_ringbuf_output(&events, &row, sizeof(row), 0))
        __sync_fetch_and_add(&counts->lost, 1);
}
