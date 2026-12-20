/* Observe the TCP connections of service-a.service to and from nginx.
 * The kernel supplies socket metadata, so this program needs no packet parser.
 */
#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "detector.h"
#include "stream.h"
#include "publish.h"

#define SERVICE_PORT 8080

struct detector_state {
    struct bpf_spin_lock lock;
    __u64 sequence;
    struct sliding_window window;
};

/* Each A node loads its own copy. All CPUs on that node share one entry. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct detector_state);
} detector SEC(".maps");

static __always_inline void observe_connection(__u64 elapsed_ns, __u32 direction)
{
    __u32 key = 0;
    struct detector_state *state = bpf_map_lookup_elem(&detector, &key);
    if (!state)
        return;

    struct observation event = { .elapsed_ns = elapsed_ns, .direction = direction };
    __u64 number = elapsed_ns / BUCKET_NS;
    __u64 sequence;

    /* Only inline arithmetic and memory access while locked. The timestamp
     * and map lookup happen before the lock, publication happens after it. */
    bpf_spin_lock(&state->lock);
    sequence = state->sequence++;
    update_window(&state->window, &event, number, TOLERANCE);
    bpf_spin_unlock(&state->lock);

    publish(sequence, &event);
}

/* nginx initiates incoming connections. A initiates downstream connections.
 * SOCK_OPS supplies local_port in host order and remote_port in network order.
 * Only active opens count toward O, even if TCP retransmits a SYN.
 */
static __always_inline __u32 connection_direction(struct bpf_sock_ops *ctx)
{
    if (ctx->family != IPV4_FAMILY || ctx->remote_ip4 != bpf_htonl(LB_IPV4))
        return 0;

    if (ctx->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB && ctx->local_port == SERVICE_PORT)
        return 'I';
    if (ctx->op == BPF_SOCK_OPS_TCP_CONNECT_CB && bpf_ntohl(ctx->remote_port) == SERVICE_PORT)
        return 'O';
    return 0;
}

SEC("sockops")
int observe_tcp(struct bpf_sock_ops *ctx)
{
    __u32 direction = connection_direction(ctx);
    if (direction)
        observe_connection(bpf_ktime_get_ns() - START_NS, direction);

    /* Some callbacks ask for TCP settings. Leave the kernel defaults in place. */
    ctx->reply = -1;
    return 1;
}

char program_license[] SEC("license") = "GPL";
