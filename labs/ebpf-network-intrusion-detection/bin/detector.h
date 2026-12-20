/* Service A normally opens one downstream TCP connection per incoming one.
 * The caller supplies one zero-initialized observation and holds the node's
 * lock for the whole update. This code also runs in the offline C tests.
 */
#ifndef TCP_DETECTOR_H
#define TCP_DETECTOR_H

#define BUCKET_COUNT 10

struct bucket {
    __u64 number;    /* Absolute time bucket. The array index alone repeats. */
    __u64 incoming;
    __u64 outgoing;
};

struct sliding_window {
    __u64 latest;
    struct bucket slots[BUCKET_COUNT];
};

/* Each outgoing decision records the exact counts used under the lock.
 * Incoming and expired events have no decision and keep both counts zero.
 */
struct observation {
    __u64 elapsed_ns;
    __u64 latest;
    __u64 incoming;
    __u64 outgoing;
    __u32 direction;
    __u32 expired;
    __u32 alert;
};

/* latest is always the greatest bucket number observed so far. Using age
 * avoids subtracting ten from a small unsigned bucket number at startup. */
static __always_inline int in_window(__u64 number, __u64 latest)
{
    return latest - number < BUCKET_COUNT;
}

static __always_inline void count_connection(struct sliding_window *window,
                                             __u64 number, __u32 direction)
{
    /* Clang 10 lowers modulo to division, multiplication and subtraction.
     * The verifier loses the range of the remainder. Read it once through
     * volatile so Clang keeps the explicit bound on the actual array index. */
    volatile __u64 remainder = number % BUCKET_COUNT;
    __u64 index = remainder;
    if (index >= BUCKET_COUNT)
        return;

    struct bucket *slot = &window->slots[index];
    if (slot->number != number) {
        /* First event in this generation. A slot may have skipped many turns. */
        slot->number = number;
        slot->incoming = 0;
        slot->outgoing = 0;
    }

    if (direction == 'I')
        slot->incoming++;
    else
        slot->outgoing++;
}

static __always_inline void evaluate_outgoing(const struct sliding_window *window,
                                              struct observation *event, __u32 tolerance)
{
    /* Quiet slots may contain old data. Check every slot, even after long idle gaps. */
#ifdef __clang__
#pragma clang loop unroll(full)
#endif
    for (int i = 0; i < BUCKET_COUNT; i++) {
        const struct bucket *slot = &window->slots[i];
        if (in_window(slot->number, window->latest)) {
            event->incoming += slot->incoming;
            event->outgoing += slot->outgoing;
        }
    }
    /* Strict inequality. Compare before subtracting unsigned counters. */
    event->alert = event->outgoing > event->incoming &&
                   event->outgoing - event->incoming > tolerance;
}

static __always_inline void update_window(struct sliding_window *window,
                                          struct observation *event,
                                          __u64 number, __u32 tolerance)
{
    /* CPUs can acquire the lock in a different order from their timestamps.
     * Keep the original bucket for late events, but never rewind the window. */
    if (number > window->latest)
        window->latest = number;
    event->latest = window->latest;

    /* Check BEFORE touching the slot. An expired event may share its index
     * with a new generation that has already accumulated valid counts. */
    if (!in_window(number, window->latest)) {
        event->expired = 1;
        return;
    }

    count_connection(window, number, event->direction);
    if (event->direction == 'O')
        evaluate_outgoing(window, event, tolerance);
}

#endif
