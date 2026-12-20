"""One bounded workload profile per Labtainers instance. No detector inputs."""
from dataclasses import dataclass
from pathlib import Path
import random

SECOND = 1_000_000_000
CASE_FILE = Path("/etc/connection-case")


@dataclass(frozen=True)
class Profile:
    node: str
    rate: int
    multiplier: float
    normal: int
    comparison: int
    recovery: int

    @classmethod
    def decode(cls, number):
        # This fork of RAND_REPLACE can also return the upper endpoint + 1.
        if not 0 <= number <= 65536:
            raise ValueError("Invalid Labtainers profile")
        return cls(node="a-green" if number & 1 else "a-blue",
                   rate=5 if number & 2 else 4,
                   multiplier=2 if number & 4 else 1.5,
                   normal=20 if number & 8 else 15,
                   comparison=20 if number & 16 else 15,
                   recovery=20 if number & 32 else 15)

    @classmethod
    def load(cls):
        text = CASE_FILE.read_text().strip()
        if not text.isdecimal():
            raise ValueError("Labtainers parameterization has not completed")
        return cls.decode(int(text))

    def phases(self):
        """Half-open intervals in seconds relative to the run's monotonic start."""
        start = 0
        for name, duration in (("warmup", 5), ("normal", self.normal),
                               ("elevated", self.comparison), ("settle", 5),
                               ("comparison", self.comparison), ("drain", 5),
                               ("recovery", self.recovery), ("finish", 5)):
            yield name, start, start + duration
            start += duration

    def bounds(self, name):
        return next((lo, hi) for phase, lo, hi in self.phases() if phase == name)

    def slots(self, run):
        """One sequential client. Jitter within slots and leave time to finalize."""
        rng = random.Random(run)
        for phase, lo, hi in self.phases():
            if phase == "finish":
                break
            rate = self.rate * (self.multiplier if phase == "elevated" else 1)
            count = round((hi - lo) * rate)
            for index in range(count):
                offset = (index + rng.uniform(0.3, 0.7)) / count
                yield phase, int((lo + offset * (hi - lo)) * SECOND)

    def check_again(self, node, work, elapsed_ns):
        """A redundant consistency check on one instance of the read-only lab app."""
        lo, hi = self.bounds("comparison")
        if node != self.node or not lo * SECOND <= elapsed_ns < hi * SECOND:
            return False
        # The load balancer alternates nodes. Selecting odd work IDs alone
        # would assign all checks to one side. Select half of each eight jobs.
        return self.multiplier == 2 or (int(work) - 1) % 8 < 4
