#!/usr/bin/env python3
import time
from typing import Dict, Optional


def compute_gamma(p_benign: float, alpha: float = 1.0, c_green: float = 70.0, burst_mult: float = 3.0) -> float:
    """Derive AIMD multiplicative decrease factor gamma from expected benign cancel rate."""
    p_tol = min(0.50, max(0.01, p_benign * burst_mult))
    gamma = 1.0 - ((1.0 - p_tol) * alpha) / (p_tol * c_green)
    return min(0.98, max(0.50, gamma))

class CreditDefenseConfig:
    def __init__(
        self,
        p_benign: float = 0.03,
        burst_mult: float = 3.0,
        alpha: float = 1.0,
        gamma: Optional[float] = None,
        c_max: float = 100.0,
        c_init: float = 70.0,
        c_green: float = 70.0,
        c_recover: float = 85.0,
        c_red: float = 20.0,
        base_max_streams: int = 100,
        max_pace_ms: float = 50.0,
        cold_start_streams: int = 10,
        max_strikes: int = 3,
        decay_s: float = 10.0,
    ):
        self.p_benign = p_benign
        self.burst_mult = burst_mult
        self.p_tol = min(0.50, max(0.01, p_benign * burst_mult))
        self.alpha = alpha
        self.gamma = (
            gamma
            if gamma is not None
            else compute_gamma(p_benign, alpha=alpha, c_green=c_green, burst_mult=burst_mult)
        )
        self.c_max = c_max
        self.c_init = c_init
        self.c_green = c_green
        self.c_recover = c_recover
        self.c_red = c_red
        self.base_max_streams = base_max_streams
        self.max_pace_s = max_pace_ms / 1000.0
        self.cold_start_streams = cold_start_streams
        self.max_strikes = max_strikes
        self.decay_s = decay_s


class ConnectionReputation:
    """Per-connection Layer-7 AIMD reputation state machine (no IP-level state)."""

    def __init__(self, cfg: CreditDefenseConfig):
        self.cfg = cfg
        self.credit = cfg.c_init
        self.min_credit = cfg.c_init
        self.zone = "GREEN"
        self.total_streams = 0
        self.strikes = 0
        self.yellow_entries = 0
        self.green_since: Optional[float] = time.monotonic()
        self.last_sent_max_streams = cfg.base_max_streams
        self.dropped = False
        self.drop_reason = ""

    def _compute_allowed_streams(self) -> int:
        if self.zone == "GREEN":
            return self.cfg.base_max_streams
        if self.zone == "RED":
            return 0
        raw = int((self.credit / self.cfg.c_max) * self.cfg.base_max_streams)
        # Quantize to steps of 5 (min 1) to avoid sending SETTINGS on every tiny credit tick
        return max(1, (raw // 5) * 5)

    def current_pacing_delay_s(self) -> float:
        if self.zone != "YELLOW":
            return 0.0
        return max(0.0, (1.0 - (self.credit / self.cfg.c_max)) * self.cfg.max_pace_s)

    def _evaluate_zone(self, now: float, reason: str, force_red: bool = False) -> Dict:
        prev_zone = self.zone

        if force_red or self.credit < self.cfg.c_red:
            new_zone = "RED"
        elif prev_zone == "YELLOW":
            # Hysteresis: stay in YELLOW until credit reaches c_recover to stop boundary chatter
            new_zone = "GREEN" if self.credit >= self.cfg.c_recover else "YELLOW"
        elif self.credit < self.cfg.c_green:
            new_zone = "YELLOW"
        else:
            new_zone = "GREEN"

        if new_zone == "YELLOW":
            self.green_since = None
            if prev_zone == "GREEN":
                self.yellow_entries += 1
                # Credit still drops from stream #1, but strikes wait until cold_start_streams
                if self.total_streams >= self.cfg.cold_start_streams:
                    self.strikes += 1
                    if self.strikes >= self.cfg.max_strikes:
                        new_zone = "RED"
                        reason = f"STRIKE_LIMIT({self.strikes}/{self.cfg.max_strikes})"
        elif new_zone == "GREEN":
            if self.green_since is None:
                self.green_since = now
            elif self.strikes > 0 and (now - self.green_since) >= self.cfg.decay_s:
                self.strikes = max(0, self.strikes - 1)
                self.green_since = now

        self.zone = new_zone
        allowed = self._compute_allowed_streams()
        send_settings = False
        if new_zone in ("GREEN", "YELLOW") and allowed != self.last_sent_max_streams:
            send_settings = True
            self.last_sent_max_streams = allowed

        action = "NONE"
        if new_zone == "RED":
            action = "GOAWAY"
            if not self.dropped:
                self.dropped = True
                self.drop_reason = reason
        elif new_zone == "YELLOW":
            action = "CLAMP_PACE" if send_settings else "PACE"

        return {
            "prev_zone": prev_zone,
            "zone": new_zone,
            "zone_changed": (new_zone != prev_zone),
            "action": action,
            "reason": reason,
            "credit": self.credit,
            "strikes": self.strikes,
            "allowed_streams": allowed,
            "send_settings": send_settings,
            "pacing_delay_s": self.current_pacing_delay_s(),
        }

    def on_complete(self) -> Dict:
        now = time.monotonic()
        self.total_streams += 1
        self.credit = min(self.cfg.c_max, self.credit + self.cfg.alpha)
        return self._evaluate_zone(now, "STREAM_DONE")

    def on_reset(self, rst_type: str) -> Dict:
        now = time.monotonic()
        self.total_streams += 1
        self.credit = self.credit * self.cfg.gamma
        if self.credit < self.min_credit:
            self.min_credit = self.credit
        return self._evaluate_zone(now, rst_type)

    def on_protocol_error(self, detail: str = "PROTOCOL_ERROR") -> Dict:
        now = time.monotonic()
        self.total_streams += 1
        self.credit = self.credit * self.cfg.gamma
        if self.credit < self.min_credit:
            self.min_credit = self.credit
        return self._evaluate_zone(now, detail, force_red=True)
