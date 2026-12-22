#!/usr/bin/env python3
# Monte Carlo evaluation harness: detection, BER and padding-overhead metrics.
import argparse
import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sender"))
import pktlen_common as pc

BENIGN_PROFILE = {
    "mix_prob": 0.6, "mean1": 40, "sd1": 15, "mean2": 150, "sd2": 60,
    "lo": 8, "hi": 300,
}

# Detector defaults (center of the parameterized ranges in parameter.config)
WINDOW = 128
MIN_WINDOW_FOR_SCORE = 16
BIN_WIDTH = 4
HIST_LO, HIST_HI = 0, 520
BASELINE_N = 400
THRESHOLD = 0.55          # center of the 0.52-0.58 parameterized range
BASE_LEN, STEP = 8, 8
SENDER_INTERVAL_SEC = 0.08


def sample_benign_length(rng: random.Random, profile=BENIGN_PROFILE) -> int:
    if rng.random() < profile["mix_prob"]:
        L = rng.gauss(profile["mean1"], profile["sd1"])
    else:
        L = rng.gauss(profile["mean2"], profile["sd2"])
    return int(max(profile["lo"], min(profile["hi"], round(L))))


def learn_baseline(rng: random.Random, n=BASELINE_N):
    lengths = [sample_benign_length(rng) for _ in range(n)]
    return pc.histogram(lengths, BIN_WIDTH, HIST_LO, HIST_HI)


def score_stream(lengths, baseline_hist, window=WINDOW):
    # Yields the anomaly score after each packet, None before min window size.
    from collections import deque
    buf = deque(maxlen=window)
    for L in lengths:
        buf.append(L)
        if len(buf) < MIN_WINDOW_FOR_SCORE:
            yield None
        else:
            yield pc.anomaly_score(list(buf), baseline_hist, BIN_WIDTH, HIST_LO, HIST_HI)


def detection_delay(lengths, baseline_hist, threshold=THRESHOLD):
    for i, score in enumerate(score_stream(lengths, baseline_hist)):
        if score is not None and score > threshold:
            return i + 1  # packets needed to trip the detector
    return None  # never detected


def attacker_length_stream(codebook: pc.Codebook, n_packets: int, message=b"exfiltrated-secret-data"):
    frame = pc.build_frame(message)
    symbols = pc.bytes_to_symbols(frame, codebook.size)
    lengths = []
    i = 0
    while len(lengths) < n_packets:
        lengths.append(codebook.encode(symbols[i % len(symbols)]))
        i += 1
    return lengths


def detection_metrics(rng: random.Random, K: int, trials: int):
    codebook = pc.Codebook(K, base_len=BASE_LEN, step=STEP)
    baseline_hist = learn_baseline(rng)

    tp = fn = 0
    delays = []
    for _ in range(trials):
        lengths = attacker_length_stream(codebook, WINDOW + 40)
        d = detection_delay(lengths, baseline_hist)
        if d is not None:
            tp += 1
            delays.append(d)
        else:
            fn += 1

    fp = tn = 0
    for _ in range(trials):
        # Benign window is filled during the learning phase, as in the live lab
        lengths = [sample_benign_length(rng) for _ in range(2 * WINDOW + 40)]
        scores = list(score_stream(lengths, baseline_hist))
        if any(s > THRESHOLD for s in scores[WINDOW:]):
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall and not math.isnan(precision) and not math.isnan(recall) and (precision + recall) > 0
          else float("nan"))
    fpr = fp / (fp + tn) if (fp + tn) else float("nan")
    mean_delay = sum(delays) / len(delays) if delays else None

    bits_per_packet = pc.bits_per_symbol(K)
    bits_per_sec = bits_per_packet / SENDER_INTERVAL_SEC

    return {
        "codebook_size": K,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fpr,
        "mean_detection_delay_packets": mean_delay,
        "bits_per_packet": bits_per_packet,
        "bits_per_sec": bits_per_sec,
    }


def simulate_ber(rng: random.Random, K: int, loss_prob: float, trials: int,
                  message=b"exfiltrated-secret-data"):
    codebook = pc.Codebook(K, base_len=BASE_LEN, step=STEP)
    frame = pc.build_frame(message)
    symbols = pc.bytes_to_symbols(frame, K)

    total_bits = 0
    error_bits = 0
    frames_recovered = 0
    for _ in range(trials):
        parser = pc.FrameParser()
        # A lost packet never arrives, so its bits are absent from the stream.
        bitstr = ""
        for sym in symbols:
            if rng.random() < loss_prob:
                continue
            b = pc.bits_per_symbol(K)
            bitstr += f"{sym:0{b}b}"
        for i in range(0, len(bitstr) - 7, 8):
            parser.feed_byte(int(bitstr[i:i + 8], 2))
        payload = parser.pop_frame()
        total_bits += len(message) * 8
        if payload == message:
            frames_recovered += 1
        else:
            # CRC-gated framing: count the whole payload as an error.
            error_bits += len(message) * 8

    ber = error_bits / total_bits if total_bits else float("nan")
    frame_success_rate = frames_recovered / trials if trials else float("nan")
    return {"codebook_size": K, "loss_prob": loss_prob, "ber": ber,
            "frame_success_rate": frame_success_rate}


def padding_overhead(K_values, pad_fixed_len=48, pad_random_range=(16, 280)):
    results = []
    for K in K_values:
        codebook = pc.Codebook(K, base_len=BASE_LEN, step=STEP)
        avg_covert_len = sum(codebook.lengths) / len(codebook.lengths)
        fixed_overhead = (pad_fixed_len - avg_covert_len) / avg_covert_len
        avg_random = (pad_random_range[0] + pad_random_range[1]) / 2
        random_overhead = (avg_random - avg_covert_len) / avg_covert_len
        results.append({
            "codebook_size": K,
            "avg_covert_packet_len": avg_covert_len,
            "pad_fixed_overhead": fixed_overhead,
            "pad_random_overhead": random_overhead,
        })
    return results


def benign_goodput_impact(rng, trials, warm=True):
    # Runs benign flows through the detector and pads flagged packets.
    total = padded = bytes_in = bytes_out = 0
    for _ in range(trials):
        baseline_hist = learn_baseline(rng)
        lengths = [sample_benign_length(rng) for _ in range(2 * WINDOW + 40)]
        scores = list(score_stream(lengths, baseline_hist))
        start = WINDOW if warm else 0
        for L, score in zip(lengths[start:], scores[start:]):
            total += 1
            bytes_in += L
            if score is not None and score > THRESHOLD:
                padded += 1
                bytes_out += rng.randint(16, 280)
            else:
                bytes_out += L
    return {"packets": total, "padded_fraction": padded / total,
            "byte_overhead": (bytes_out - bytes_in) / bytes_in}


def main():
    ap = argparse.ArgumentParser(description="pktlen-covert evaluation harness")
    ap.add_argument("--trials", type=int, default=200,
                     help="Monte Carlo trials per codebook size (default 200)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--k-values", type=int, nargs="+", default=[4, 8, 16, 32, 64, 128],
                     help="Codebook sizes to sweep (must be powers of two)")
    ap.add_argument("--loss-probs", type=float, nargs="+", default=[0.0, 0.01, 0.05, 0.10])
    ap.add_argument("--out", type=str, default=None, help="Optional path to write JSON report")
    args = ap.parse_args()

    rng = random.Random(args.seed)

    print("=" * 78)
    print("pktlen-covert: experimental evaluation")
    print("=" * 78)

    print("\n-- Detection: capacity vs. detectability tradeoff "
          f"(window={WINDOW}, threshold={THRESHOLD}, trials={args.trials}/K) --")
    header = f"{'K':>5} {'bits/pkt':>9} {'bits/s':>8} {'precision':>10} {'recall':>8} {'f1':>6} {'FPR':>6} {'mean_delay':>11}"
    print(header)
    detection_results = []
    for K in args.k_values:
        m = detection_metrics(rng, K, args.trials)
        detection_results.append(m)
        print(f"{K:>5} {m['bits_per_packet']:>9} {m['bits_per_sec']:>8.1f} "
              f"{m['precision']:>10.3f} {m['recall']:>8.3f} {m['f1']:>6.3f} "
              f"{m['false_positive_rate']:>6.3f} "
              f"{(m['mean_detection_delay_packets'] or float('nan')):>11.1f}")

    print("\n-- Bit-error rate under simulated packet loss --")
    print(f"{'K':>5} {'loss%':>7} {'BER':>10} {'frame_success_rate':>20}")
    ber_results = []
    for K in (4, 16, 64):
        for p in args.loss_probs:
            m = simulate_ber(rng, K, p, trials=max(50, args.trials // 2))
            ber_results.append(m)
            print(f"{K:>5} {p * 100:>6.1f}% {m['ber']:>10.4f} {m['frame_success_rate']:>20.3f}")

    print("\n-- Padding defense overhead --")
    pad_results = padding_overhead(args.k_values)
    print(f"{'K':>5} {'avg_covert_len':>15} {'fixed_overhead':>15} {'random_overhead':>16}")
    for r in pad_results:
        print(f"{r['codebook_size']:>5} {r['avg_covert_packet_len']:>15.1f} "
              f"{r['pad_fixed_overhead']:>+15.2%} {r['pad_random_overhead']:>+16.2%}")

    print("\n-- Benign goodput impact of the defense --")
    goodput = {
        "warm_window": benign_goodput_impact(rng, args.trials, warm=True),
        "new_flow": benign_goodput_impact(rng, args.trials, warm=False),
    }
    for name, g in goodput.items():
        print(f"  {name:>12}: padded {g['padded_fraction']:.3%} of {g['packets']} packets, "
              f"byte overhead {g['byte_overhead']:+.3%}")

    report = {
        "detection": detection_results,
        "ber": ber_results,
        "padding_overhead": pad_results,
        "benign_goodput": goodput,
        "params": {
            "window": WINDOW, "threshold": THRESHOLD, "trials": args.trials,
            "sender_interval_sec": SENDER_INTERVAL_SEC,
        },
    }
    if args.out:
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\nWrote JSON report to {args.out}")


if __name__ == "__main__":
    main()
