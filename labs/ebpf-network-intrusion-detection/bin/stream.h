/* Shared layout for the kernel producer and the native ring reader. */
struct record {
    __u64 sequence;
    __u64 elapsed_ns;
    __u64 latest;
    __u64 incoming;
    __u64 outgoing;
    __u32 direction;
    __u32 expired;
    __u32 alert;
    __u32 reserved;
};

struct stream_counts {
    __u64 observed;
    __u64 lost;
};
