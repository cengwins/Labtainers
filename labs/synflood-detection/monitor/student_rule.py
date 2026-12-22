"""Your defense rule. Complete both functions, then run the defense trial.

Once per second the monitor passes you the outcome of the connection attempts
that started in one earlier second, after waiting two seconds for each attempt:
  started    distinct connection attempts (N)
  completed  attempts that finished the TCP handshake (C)
  reset      attempts that were reset before completion (X)
"""


def is_attack(started, completed, reset):
    """Return True if these outcomes look like a SYN flood.

    A legitimate burst of completed connections must return False.
    """
    raise NotImplementedError("Complete is_attack in student_rule.py")


def choose_source(observations):
    """Return the one source address to block, or None to block nothing.

    observations maps each source address to a dictionary with the keys
    "started", "completed" and "reset". During an outage, legitimate clients
    also fail to connect. Blocking the wrong source harms real users.
    """
    raise NotImplementedError("Complete choose_source in student_rule.py")
