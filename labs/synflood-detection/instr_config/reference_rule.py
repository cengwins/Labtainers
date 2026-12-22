"""Instructor reference solution for monitor/student_rule.py."""

MIN_STARTED = 50
MIN_UNRESOLVED = 0.5


def is_attack(started, completed, reset):
    if started < MIN_STARTED:
        return False
    return (started - completed - reset) / started >= MIN_UNRESOLVED


def choose_source(observations):
    suspects = {source: row["started"] - row["completed"] - row["reset"]
                for source, row in observations.items()
                if is_attack(row["started"], row["completed"], row["reset"])}
    return max(suspects, key=suspects.get) if suspects else None
