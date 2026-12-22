#!/usr/bin/env python3
import argparse
import collections
import csv
import math
import os
import random
import time

import covert_channel as cc
import covert_features as cf

HERE = os.path.dirname(os.path.abspath(__file__))

BENIGN_PROFILES = (
    'short_http',
    'keepalive_web',
    'bulk_upload',
    'congested_flow',
    'interactive_ssh',
)


def generate_covert_flow(rng, field, redundancy=2, stego_period=1, seg_delay=0.02,
                         base_window=64240, channel_key='rlkey'):
    secret = f'{rng.randrange(16 ** 12):012x}'.encode()
    values = cc.encode(secret, field, redundancy=redundancy)
    seq = rng.randint(1000, 0x7FFFFFFF)
    t = 0.0
    cur_win = base_window
    segs = []
    for v in values:
        h = {'seq': seq, 'window': base_window}
        field.embed(h, v, base_window=base_window, channel_key=channel_key)
        cur_win = h['window']
        segs.append((cur_win, t, True))
        seq = (seq + 54) & 0xFFFFFFFF
        t += seg_delay * rng.uniform(0.85, 1.15)
        for _ in range(stego_period - 1):
            segs.append((cur_win, t, False))
            seq = (seq + 54) & 0xFFFFFFFF
            t += seg_delay * rng.uniform(0.85, 1.15)
    return segs


def generate_benign_flow(rng, n_segs=None, seg_delay=0.02, profile=None):
    prof = profile or rng.choice(BENIGN_PROFILES)
    base = rng.choice((502, 509, 1024, 29200, 64240))
    w = base
    t = 0.0
    segs = []

    if prof == 'short_http':
        total = n_segs if n_segs is not None else rng.randint(10, 24)
        for i in range(total):
            if i == total - 2 and rng.random() < 0.4:
                w = max(256, w - rng.choice((1, 2)))
            segs.append((w, t, False))
            t += seg_delay * rng.uniform(0.5, 1.8)
    elif prof == 'keepalive_web':
        total = n_segs if n_segs is not None else rng.randint(36, 110)
        burst_len = rng.randint(6, 14)
        for i in range(total):
            pos = i % burst_len
            if i > 0 and pos == 0:
                t += rng.uniform(0.08, 0.45)
                if w < base:
                    w = min(base, w + rng.choice((1, 2, 4, 32)))
            elif pos == burst_len - 1 and rng.random() < 0.45:
                w = max(256, w - rng.choice((1, 2, 3, 32)))
            segs.append((w, t, False))
            t += seg_delay * rng.uniform(0.4, 1.5)
    elif prof == 'bulk_upload':
        total = n_segs if n_segs is not None else rng.randint(45, 140)
        step_every = rng.randint(8, 18)
        direction = -1
        for i in range(total):
            if i > 0 and i % step_every == 0:
                delta = rng.choice((16, 32, 64, 128))
                w = max(256, min(65500, w + direction * delta))
                if w <= max(256, base - 512) or w >= min(65500, base + 512):
                    direction = -direction
            elif rng.random() < 0.03:
                w = max(256, w - 1)
            segs.append((w, t, False))
            t += seg_delay * rng.uniform(0.3, 1.2)
    elif prof == 'congested_flow':
        total = n_segs if n_segs is not None else rng.randint(40, 105)
        in_burst = 0
        burst_dir = -1
        for i in range(total):
            if in_burst == 0 and rng.random() < 0.07:
                in_burst = rng.randint(3, 6)
                burst_dir = -1 if w >= base - 8 else 1
            if in_burst > 0:
                w = max(256, min(65500, w + burst_dir * rng.choice((1, 2, 3))))
                in_burst -= 1
            segs.append((w, t, False))
            t += seg_delay * rng.uniform(0.5, 2.5)
    else:
        total = n_segs if n_segs is not None else rng.randint(25, 85)
        for i in range(total):
            if rng.random() < 0.06:
                w = max(256, min(65500, w + rng.choice((-2, -1, 1, 2))))
            segs.append((w, t, False))
            t += rng.uniform(0.01, 0.25)

    return segs


class CovertChannelEnv:
    def __init__(self, window=10.0, step_size=4, min_segs=12, seg_delay=0.02,
                 fields=(0, 1, 2), periods=(1, 2, 4, 8), covert_prob=0.5,
                 redundancy=2):
        self.window = float(window)
        self.step_size = int(step_size)
        self.min_segs = int(min_segs)
        self.seg_delay = float(seg_delay)
        self.fields = tuple(fields)
        self.periods = tuple(periods)
        self.covert_prob = float(covert_prob)
        self.redundancy = int(redundancy)
        self.observation_dim = len(cf.FEATURE_NAMES)
        self.action_dim = len(cf.ACTIONS)
        self.rng = random.Random()
        self.decider = cf.Decision(40, self.window, min_segs=self.min_segs)
        self._flow = []
        self._idx = 0
        self._win = collections.deque()
        self._is_covert = False
        self._field_name = 'benign'
        self._period = 0
        self._leaked = 0
        self._done = True

    def _obs(self):
        windows = [w for _, w in self._win]
        feats = cf.extract_window_features(windows)
        return cf.feature_vector(feats), feats

    def _advance(self, count):
        end = min(self._idx + count, len(self._flow))
        while self._idx < end:
            w, t, is_cov = self._flow[self._idx]
            self._win.append((t, w))
            while self._win and self._win[0][0] < t - self.window:
                self._win.popleft()
            if is_cov:
                self._leaked += 1
            self._idx += 1

    def reset(self, seed=None, options=None):
        if seed is not None:
            self.rng.seed(seed)
        opts = options or {}
        if 'is_covert' in opts:
            self._is_covert = bool(opts['is_covert'])
        else:
            self._is_covert = self.rng.random() < self.covert_prob

        self._win = collections.deque()
        self._idx = 0
        self._leaked = 0
        self._done = False

        if self._is_covert:
            fid = opts.get('field', self.rng.choice(self.fields))
            period = opts.get('stego_period', self.rng.choice(self.periods))
            field = cc.field_by_id(fid)
            self._field_name = field.name
            self._period = period
            self._flow = generate_covert_flow(
                self.rng, field, redundancy=self.redundancy,
                stego_period=period, seg_delay=self.seg_delay)
        else:
            prof = opts.get('benign_profile', self.rng.choice(BENIGN_PROFILES))
            self._field_name = prof
            self._period = 0
            self._flow = generate_benign_flow(
                self.rng, n_segs=opts.get('benign_segs'),
                seg_delay=self.seg_delay, profile=prof)

        self._advance(self.step_size)
        obs, feats = self._obs()
        info = {
            'is_covert': self._is_covert,
            'field': self._field_name,
            'stego_period': self._period,
            'seg_count': len(self._win),
            'score': self.decider.score(feats),
        }
        return obs, info

    def step(self, action):
        if self._done:
            raise RuntimeError('episode finished; call reset()')

        obs, feats = self._obs()
        t_now = self._flow[self._idx - 1][1] if self._idx > 0 else 0.0
        score = self.decider.score(feats)

        if action in (1, 2):
            self._done = True
            if self._is_covert:
                bonus = 1.0 if action == 2 else 0.0
                leak_pen = 0.02 * self._leaked
                reward = 3.0 + bonus - leak_pen
                outcome = 'TP'
            else:
                reward = -10.0 if action == 2 else -6.0
                outcome = 'FP'
            info = {
                'is_covert': self._is_covert,
                'field': self._field_name,
                'stego_period': self._period,
                'seg_count': len(self._win),
                'leaked_covert_segs': self._leaked,
                'detect_delay_s': t_now,
                'score': score,
                'outcome': outcome,
            }
            return obs, reward, True, False, info

        if self._idx >= len(self._flow):
            self._done = True
            reward = -5.0 if self._is_covert else 2.0
            outcome = 'FN' if self._is_covert else 'TN'
            info = {
                'is_covert': self._is_covert,
                'field': self._field_name,
                'stego_period': self._period,
                'seg_count': len(self._win),
                'leaked_covert_segs': self._leaked,
                'detect_delay_s': None,
                'score': score,
                'outcome': outcome,
            }
            return obs, reward, False, True, info

        self._advance(self.step_size)
        obs, feats = self._obs()
        score = self.decider.score(feats)
        if self._idx >= len(self._flow):
            self._done = True
            reward = -5.0 if self._is_covert else 2.0
            outcome = 'FN' if self._is_covert else 'TN'
            info = {
                'is_covert': self._is_covert,
                'field': self._field_name,
                'stego_period': self._period,
                'seg_count': len(self._win),
                'leaked_covert_segs': self._leaked,
                'detect_delay_s': None,
                'score': score,
                'outcome': outcome,
            }
            return obs, reward, False, True, info

        info = {
            'is_covert': self._is_covert,
            'field': self._field_name,
            'stego_period': self._period,
            'seg_count': len(self._win),
            'leaked_covert_segs': self._leaked,
            'detect_delay_s': None,
            'score': score,
            'outcome': None,
        }
        return obs, -0.01, False, False, info


class LinearQAgent:
    def __init__(self, obs_dim, act_dim, lr=0.04, gamma=0.95, min_segs=12, seed=42):
        self.obs_dim = obs_dim
        self.act_dim = act_dim
        self.lr = lr
        self.gamma = gamma
        self.min_segs = min_segs
        self.rng = random.Random(seed)
        self.weights = [[0.0] * obs_dim for _ in range(act_dim)]
        self.bias = [0.0] * act_dim

    def q_values(self, obs):
        return [self.bias[a] + sum(self.weights[a][i] * obs[i] for i in range(self.obs_dim))
                for a in range(self.act_dim)]

    def select_action(self, obs, seg_count, epsilon=0.0):
        if seg_count < self.min_segs:
            return 0
        if self.rng.random() < epsilon:
            return self.rng.randrange(self.act_dim)
        qs = self.q_values(obs)
        best = 0
        for a in range(1, self.act_dim):
            if qs[a] > qs[best]:
                best = a
        return best

    def update(self, obs, action, reward, next_obs, done):
        qs = self.q_values(obs)
        target = reward if done else reward + self.gamma * max(self.q_values(next_obs))
        td = max(-10.0, min(10.0, target - qs[action]))
        self.bias[action] += self.lr * td
        w = self.weights[action]
        for i in range(self.obs_dim):
            w[i] += self.lr * td * obs[i]

    def to_policy(self):
        return cf.LinearPolicy(
            [row[:] for row in self.weights],
            self.bias[:],
            min_segs=self.min_segs,
        )


class DQNAgent:
    def __init__(self, obs_dim, act_dim, hidden_dim=16, lr=0.008, gamma=0.95,
                 min_segs=12, replay_cap=4000, batch_size=12, target_sync=80, seed=42):
        self.obs_dim = obs_dim
        self.act_dim = act_dim
        self.hidden_dim = hidden_dim
        self.lr = lr
        self.gamma = gamma
        self.min_segs = min_segs
        self.batch_size = batch_size
        self.target_sync = target_sync
        self.rng = random.Random(seed)
        self.replay = collections.deque(maxlen=replay_cap)
        self.steps = 0

        s1 = math.sqrt(2.0 / obs_dim)
        s2 = math.sqrt(2.0 / hidden_dim)
        self.w1 = [[self.rng.gauss(0.0, s1) for _ in range(obs_dim)] for _ in range(hidden_dim)]
        self.b1 = [0.0] * hidden_dim
        self.w2 = [[self.rng.gauss(0.0, s2) for _ in range(hidden_dim)] for _ in range(act_dim)]
        self.b2 = [0.0] * act_dim
        self._sync_target()

    def _sync_target(self):
        self.tw1 = [row[:] for row in self.w1]
        self.tb1 = self.b1[:]
        self.tw2 = [row[:] for row in self.w2]
        self.tb2 = self.b2[:]

    def _forward(self, obs, w1, b1, w2, b2):
        h = []
        for j in range(self.hidden_dim):
            wj = w1[j]
            z = b1[j] + sum(wj[i] * obs[i] for i in range(self.obs_dim))
            h.append(z if z > 0.0 else 0.0)
        q = []
        for a in range(self.act_dim):
            wa = w2[a]
            q.append(b2[a] + sum(wa[j] * h[j] for j in range(self.hidden_dim)))
        return h, q

    def q_values(self, obs):
        _, q = self._forward(obs, self.w1, self.b1, self.w2, self.b2)
        return q

    def select_action(self, obs, seg_count, epsilon=0.0):
        if seg_count < self.min_segs:
            return 0
        if self.rng.random() < epsilon:
            return self.rng.randrange(self.act_dim)
        qs = self.q_values(obs)
        best = 0
        for a in range(1, self.act_dim):
            if qs[a] > qs[best]:
                best = a
        return best

    def remember(self, obs, action, reward, next_obs, done):
        self.replay.append((obs, action, reward, next_obs, done))

    def train_step(self):
        if len(self.replay) < self.batch_size:
            return
        batch = self.rng.sample(self.replay, self.batch_size)
        gw1 = [[0.0] * self.obs_dim for _ in range(self.hidden_dim)]
        gb1 = [0.0] * self.hidden_dim
        gw2 = [[0.0] * self.hidden_dim for _ in range(self.act_dim)]
        gb2 = [0.0] * self.act_dim

        for obs, action, reward, next_obs, done in batch:
            h, q = self._forward(obs, self.w1, self.b1, self.w2, self.b2)
            if done:
                target = reward
            else:
                _, nq = self._forward(next_obs, self.tw1, self.tb1, self.tw2, self.tb2)
                target = reward + self.gamma * max(nq)
            err = target - q[action]
            grad = max(-1.0, min(1.0, err))
            gb2[action] += grad
            w2a = self.w2[action]
            gw2a = gw2[action]
            for j in range(self.hidden_dim):
                hj = h[j]
                if hj > 0.0:
                    gw2a[j] += grad * hj
                    dh = grad * w2a[j]
                    gb1[j] += dh
                    gw1j = gw1[j]
                    for i in range(self.obs_dim):
                        gw1j[i] += dh * obs[i]

        scale = self.lr / self.batch_size
        for a in range(self.act_dim):
            self.b2[a] += scale * gb2[a]
            w2a = self.w2[a]
            gw2a = gw2[a]
            for j in range(self.hidden_dim):
                w2a[j] += scale * gw2a[j]
        for j in range(self.hidden_dim):
            self.b1[j] += scale * gb1[j]
            w1j = self.w1[j]
            gw1j = gw1[j]
            for i in range(self.obs_dim):
                w1j[i] += scale * gw1j[i]

        self.steps += 1
        if self.steps % self.target_sync == 0:
            self._sync_target()

    def to_policy(self):
        return cf.MLPPolicy(
            [row[:] for row in self.w1],
            self.b1[:],
            [row[:] for row in self.w2],
            self.b2[:],
            min_segs=self.min_segs,
        )


class StatThresholdPolicy:
    def __init__(self, threshold=40, window=10.0, min_segs=12):
        self.decider = cf.Decision(threshold, window, min_segs=min_segs)
        self.min_segs = min_segs

    def act(self, obs, seg_count):
        feats = {cf.FEATURE_NAMES[i]: obs[i] for i in range(len(cf.FEATURE_NAMES))}
        action, _ = self.decider.decide(feats, seg_count, mitigate=True)
        return action


def evaluate_policy(env, policy, episodes=300, seed=999):
    rng = random.Random(seed)
    tp = fp = tn = fn = 0
    delays = []
    total_reward = 0.0
    per_period = {}
    for _ in range(episodes):
        obs, info = env.reset(seed=rng.randrange(10 ** 9))
        done = False
        while not done:
            action = policy.act(obs, info['seg_count'])
            obs, r, term, trunc, info = env.step(action)
            total_reward += r
            done = term or trunc
        out = info['outcome']
        p = info['stego_period']
        if info['is_covert']:
            rec_pair = per_period.setdefault(p, [0, 0])
            rec_pair[1] += 1
            if out == 'TP':
                rec_pair[0] += 1
        if out == 'TP':
            tp += 1
            if info['detect_delay_s'] is not None:
                delays.append(info['detect_delay_s'])
        elif out == 'FP':
            fp += 1
        elif out == 'TN':
            tn += 1
        else:
            fn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    mean_delay = sum(delays) / len(delays) if delays else float('nan')
    return {
        'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
        'precision': prec, 'recall': rec, 'f1': f1, 'fpr': fpr,
        'mean_delay_s': mean_delay, 'mean_reward': total_reward / episodes,
        'per_period': per_period,
    }


def train_agent(episodes=1500, seed=42, min_segs=12, periods=(1, 2, 4, 8)):
    env = CovertChannelEnv(min_segs=min_segs, periods=periods)
    base_lr = 0.02
    agent = LinearQAgent(env.observation_dim, env.action_dim, lr=base_lr, min_segs=min_segs, seed=seed)
    rng = random.Random(seed)
    for ep in range(episodes):
        eps = max(0.08, 0.7 * (1.0 - ep / max(1, episodes)))
        agent.lr = base_lr / (1.0 + ep / 500.0)
        obs, info = env.reset(seed=rng.randrange(10 ** 9))
        done = False
        while not done:
            segs = info['seg_count']
            action = agent.select_action(obs, segs, epsilon=eps)
            next_obs, r, term, trunc, info = env.step(action)
            done = term or trunc
            if segs >= min_segs:
                agent.update(obs, action, r, next_obs, done)
            obs = next_obs
    return env, agent.to_policy()


def train_dqn(episodes=1500, seed=42, min_segs=12, periods=(1, 2, 4, 8), hidden_dim=24):
    env = CovertChannelEnv(min_segs=min_segs, periods=periods)
    base_lr = 0.018
    agent = DQNAgent(
        env.observation_dim, env.action_dim, hidden_dim=hidden_dim,
        lr=base_lr, min_segs=min_segs, batch_size=16, target_sync=100, seed=seed,
    )
    rng = random.Random(seed)
    for ep in range(episodes):
        eps = max(0.06, 0.75 * (1.0 - ep / max(1, episodes)))
        agent.lr = base_lr / (1.0 + ep / 600.0)
        obs, info = env.reset(seed=rng.randrange(10 ** 9))
        done = False
        while not done:
            segs = info['seg_count']
            action = agent.select_action(obs, segs, epsilon=eps)
            next_obs, r, term, trunc, info = env.step(action)
            done = term or trunc
            if segs >= min_segs:
                agent.remember(obs, action, r, next_obs, done)
                agent.train_step()
            obs = next_obs
    return env, agent.to_policy()


def run_benchmark(episodes=1200, eval_episodes=300, min_segs=12, periods=(1, 2, 4, 8),
                  threshold=40, seed=42, out_dir=None):
    eval_env = CovertChannelEnv(min_segs=min_segs, periods=periods)
    results = []

    stat_pol = StatThresholdPolicy(threshold=threshold, min_segs=min_segs)
    res_stat = evaluate_policy(eval_env, stat_pol, episodes=eval_episodes, seed=seed + 100)
    results.append(('stat_threshold', 0.0, res_stat))

    t0 = time.monotonic()
    _, lin_pol = train_agent(episodes=episodes, seed=seed, min_segs=min_segs, periods=periods)
    lin_time = time.monotonic() - t0
    res_lin = evaluate_policy(eval_env, lin_pol, episodes=eval_episodes, seed=seed + 100)
    results.append(('linear_q', lin_time, res_lin))

    t0 = time.monotonic()
    _, dqn_pol = train_dqn(episodes=episodes, seed=seed, min_segs=min_segs, periods=periods)
    dqn_time = time.monotonic() - t0
    res_dqn = evaluate_policy(eval_env, dqn_pol, episodes=eval_episodes, seed=seed + 100)
    results.append(('dqn', dqn_time, res_dqn))

    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        lin_pol.save(os.path.join(out_dir, 'linear_policy.json'))
        dqn_pol.save(os.path.join(out_dir, 'dqn_policy.json'))
        csv_path = os.path.join(out_dir, 'rl_benchmark.csv')
        with open(csv_path, 'w', newline='') as f:
            w = csv.writer(f, lineterminator='\n')
            w.writerow([
                'model', 'TP', 'FP', 'TN', 'FN',
                'precision', 'recall', 'f1', 'fpr',
                'mean_delay_s', 'mean_reward', 'train_time_s',
            ])
            for name, tr_s, r in results:
                w.writerow([
                    name, r['TP'], r['FP'], r['TN'], r['FN'],
                    f'{r["precision"]:.3f}', f'{r["recall"]:.3f}',
                    f'{r["f1"]:.3f}', f'{r["fpr"]:.3f}',
                    f'{r["mean_delay_s"]:.3f}' if not math.isnan(r['mean_delay_s']) else '',
                    f'{r["mean_reward"]:.3f}', f'{tr_s:.2f}',
                ])

    print(f'=== RL Benchmark (train={episodes} eps, eval={eval_episodes} eps, periods={periods}) ===')
    print(f'{"model":<16} {"TP":>4} {"FP":>4} {"TN":>4} {"FN":>4} {"prec":>6} {"rec":>6} {"F1":>6} {"FPR":>6} {"delay":>7} {"reward":>7} {"train":>7}')
    for name, tr_s, r in results:
        print(
            f'{name:<16} {r["TP"]:>4} {r["FP"]:>4} {r["TN"]:>4} {r["FN"]:>4} '
            f'{r["precision"]:>6.3f} {r["recall"]:>6.3f} {r["f1"]:>6.3f} {r["fpr"]:>6.3f} '
            f'{r["mean_delay_s"]:>6.2f}s {r["mean_reward"]:>7.2f} {tr_s:>6.2f}s'
        )
    print('\nPer-period recall:')
    header = f'{"model":<16} ' + ' '.join(f'p={p:<5}' for p in periods)
    print(header)
    for name, _, r in results:
        cols = []
        for p in periods:
            hits, tot = r['per_period'].get(p, (0, 0))
            val = hits / tot if tot else 0.0
            cols.append(f'{val:<7.3f}')
        print(f'{name:<16} ' + ' '.join(cols))
    return results, lin_pol, dqn_pol


def main():
    ap = argparse.ArgumentParser(description='RL environment, trainer, and Linear-Q vs DQN benchmark')
    ap.add_argument('--algo', choices=('linear', 'dqn'), default='dqn')
    ap.add_argument('--benchmark', action='store_true', help='benchmark stat vs Linear Q vs DQN')
    ap.add_argument('--episodes', type=int, default=1500)
    ap.add_argument('--eval-episodes', type=int, default=300)
    ap.add_argument('--min-segs', type=int, default=12)
    ap.add_argument('--threshold', type=int, default=40)
    ap.add_argument('--periods', default='1,2,4,8')
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--save', default=os.path.join(HERE, 'rl_policy.json'))
    ap.add_argument('--out-dir', default=os.path.join(HERE, 'experiments'))
    args = ap.parse_args()

    periods = tuple(int(x) for x in args.periods.split(','))
    if args.benchmark:
        run_benchmark(
            episodes=args.episodes, eval_episodes=args.eval_episodes,
            min_segs=args.min_segs, periods=periods, threshold=args.threshold,
            seed=args.seed, out_dir=args.out_dir,
        )
        return

    if args.algo == 'dqn':
        env, policy = train_dqn(
            episodes=args.episodes, seed=args.seed, min_segs=args.min_segs, periods=periods)
    else:
        env, policy = train_agent(
            episodes=args.episodes, seed=args.seed, min_segs=args.min_segs, periods=periods)
    policy.save(args.save)
    res = evaluate_policy(env, policy, episodes=args.eval_episodes, seed=args.seed + 1)
    print(f'Trained {args.algo} policy ({args.episodes} episodes) -> {args.save}')
    print(f'TP={res["TP"]} FP={res["FP"]} TN={res["TN"]} FN={res["FN"]}')
    print(f'Precision={res["precision"]:.3f} Recall={res["recall"]:.3f} F1={res["f1"]:.3f} FPR={res["fpr"]:.3f} MeanDelay={res["mean_delay_s"]:.2f}s MeanReward={res["mean_reward"]:.2f}')


if __name__ == '__main__':
    main()
