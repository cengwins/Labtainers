#!/usr/bin/env python3
import collections
import json
import math

FEATURE_NAMES = (
    'seg_count',
    'lsb1_entropy',
    'lsb2_entropy',
    'lsb4_entropy',
    'lsb_change_rate',
    'small_delta_rate',
    'sign_flip_rate',
    'unique_lsb4_ratio',
    'delta_std',
)

ACTIONS = ('OBSERVE', 'ALERT', 'MITIGATE')


def _norm_entropy(vals, bits):
    n = len(vals)
    if n == 0 or bits <= 0:
        return 0.0
    counts = collections.Counter(vals)
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return min(1.0, max(0.0, h / bits))


def extract_window_features(windows):
    n = len(windows)
    if n == 0:
        return {k: 0.0 for k in FEATURE_NAMES}

    lsb1 = [w & 0x1 for w in windows]
    lsb2 = [w & 0x3 for w in windows]
    lsb4 = [w & 0xF for w in windows]

    if n < 2:
        return {
            'seg_count': min(n / 64.0, 1.0),
            'lsb1_entropy': _norm_entropy(lsb1, 1),
            'lsb2_entropy': _norm_entropy(lsb2, 2),
            'lsb4_entropy': _norm_entropy(lsb4, 4),
            'lsb_change_rate': 0.0,
            'small_delta_rate': 0.0,
            'sign_flip_rate': 0.0,
            'unique_lsb4_ratio': len(set(lsb4)) / min(n, 16),
            'delta_std': 0.0,
        }

    transitions = n - 1
    lsb_changes = 0
    small_deltas = 0
    nz_deltas = []
    small_vals = []
    for i in range(1, n):
        if lsb4[i] != lsb4[i - 1]:
            lsb_changes += 1
        d = windows[i] - windows[i - 1]
        if d != 0:
            nz_deltas.append(d)
            if abs(d) <= 15:
                small_deltas += 1
                small_vals.append(d)

    sign_flips = 0
    if len(nz_deltas) >= 2:
        for i in range(1, len(nz_deltas)):
            if (nz_deltas[i] > 0) != (nz_deltas[i - 1] > 0):
                sign_flips += 1
        sign_flip_rate = sign_flips / (len(nz_deltas) - 1)
    else:
        sign_flip_rate = 0.0

    if len(small_vals) >= 2:
        mean_d = sum(small_vals) / len(small_vals)
        var_d = sum((x - mean_d) ** 2 for x in small_vals) / len(small_vals)
        delta_std = min(math.sqrt(var_d) / 8.0, 1.0)
    else:
        delta_std = 0.0

    return {
        'seg_count': min(n / 64.0, 1.0),
        'lsb1_entropy': _norm_entropy(lsb1, 1),
        'lsb2_entropy': _norm_entropy(lsb2, 2),
        'lsb4_entropy': _norm_entropy(lsb4, 4),
        'lsb_change_rate': lsb_changes / transitions,
        'small_delta_rate': small_deltas / transitions,
        'sign_flip_rate': sign_flip_rate,
        'unique_lsb4_ratio': len(set(lsb4)) / min(n, 16),
        'delta_std': delta_std,
    }


def feature_vector(feats):
    return [float(feats[k]) for k in FEATURE_NAMES]


class LinearPolicy:
    policy_type = 'linear'

    def __init__(self, weights, bias, min_segs=12):
        self.weights = weights
        self.bias = bias
        self.min_segs = min_segs

    @classmethod
    def load(cls, path):
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        return cls(data['weights'], data['bias'], int(data.get('min_segs', 12)))

    def save(self, path):
        with open(path, 'w', encoding='utf-8') as f:
            json.dump({
                'type': 'linear',
                'feature_names': list(FEATURE_NAMES),
                'actions': list(ACTIONS),
                'weights': self.weights,
                'bias': self.bias,
                'min_segs': self.min_segs,
            }, f, indent=2)

    def q_values(self, obs):
        out = []
        for a in range(len(self.weights)):
            w = self.weights[a]
            out.append(self.bias[a] + sum(w[i] * obs[i] for i in range(len(obs))))
        return out

    def act(self, obs, seg_count):
        if seg_count < self.min_segs:
            return 0
        qs = self.q_values(obs)
        best = 0
        for a in range(1, len(qs)):
            if qs[a] > qs[best]:
                best = a
        return best


class MLPPolicy:
    policy_type = 'dqn'

    def __init__(self, w1, b1, w2, b2, min_segs=12):
        self.w1 = w1
        self.b1 = b1
        self.w2 = w2
        self.b2 = b2
        self.min_segs = min_segs

    @classmethod
    def load(cls, path):
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        return cls(data['w1'], data['b1'], data['w2'], data['b2'], int(data.get('min_segs', 12)))

    def save(self, path):
        with open(path, 'w', encoding='utf-8') as f:
            json.dump({
                'type': 'dqn',
                'feature_names': list(FEATURE_NAMES),
                'actions': list(ACTIONS),
                'w1': self.w1,
                'b1': self.b1,
                'w2': self.w2,
                'b2': self.b2,
                'min_segs': self.min_segs,
            }, f, indent=2)

    def q_values(self, obs):
        h = []
        for j in range(len(self.w1)):
            wj = self.w1[j]
            z = self.b1[j] + sum(wj[i] * obs[i] for i in range(len(obs)))
            h.append(z if z > 0.0 else 0.0)
        out = []
        for a in range(len(self.w2)):
            wa = self.w2[a]
            out.append(self.b2[a] + sum(wa[j] * h[j] for j in range(len(h))))
        return out

    def act(self, obs, seg_count):
        if seg_count < self.min_segs:
            return 0
        qs = self.q_values(obs)
        best = 0
        for a in range(1, len(qs)):
            if qs[a] > qs[best]:
                best = a
        return best


def load_policy(path):
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    ptype = data.get('type', 'linear')
    if ptype == 'dqn':
        return MLPPolicy(data['w1'], data['b1'], data['w2'], data['b2'], int(data.get('min_segs', 12)))
    return LinearPolicy(data['weights'], data['bias'], int(data.get('min_segs', 12)))


class Decision:
    def __init__(self, threshold, window, min_segs=12, policy=None):
        self.threshold = float(threshold)
        self.window = float(window)
        self.min_segs = int(min_segs)
        self.policy = policy

    def score(self, feats):
        rate = max(feats['small_delta_rate'], feats['lsb_change_rate'])
        if rate <= 0.0:
            return 0.0
        activity = rate ** 0.4
        entropy = max(feats['lsb1_entropy'], feats['lsb2_entropy'], feats['lsb4_entropy'])
        raw = (
            0.22 * feats['small_delta_rate']
            + 0.13 * feats['lsb_change_rate']
            + 0.35 * (entropy * activity)
            + 0.22 * (feats['sign_flip_rate'] * activity)
            + 0.08 * (feats['unique_lsb4_ratio'] * activity)
        )
        return min(100.0, max(0.0, raw * 100.0))

    def decide(self, feats, seg_count, mitigate=False):
        sc = self.score(feats)
        if self.policy is not None:
            action = self.policy.act(feature_vector(feats), seg_count)
            if action == 2 and not mitigate:
                action = 1
            return action, sc
        if seg_count >= self.min_segs and sc >= self.threshold:
            return (2 if mitigate else 1), sc
        return 0, sc
