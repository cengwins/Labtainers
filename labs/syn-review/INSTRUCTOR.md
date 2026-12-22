# Instructor notes

The archive holds the labeled test intervals. The analyst compares the original rate rule, a lower rate cutoff and the handshake rule on identical observations. The parameter file selects a shared service port. The user submits counts, which pregrade checks against fixed totals before native checkwork reads the four results.

The reference answers in order are 470, 1358, 457 and 3760. With absent answers all four must fail. With correct answers all four must pass. Changing a single count should fail only that goal. The lower rate rule flags 457 of 3760 benign intervals, exceeding 5%. The handshake rule detects 1358 of 1410 attack intervals with no observed false positives. One alert can identify an episode even if several seconds are missed.

These checks grade numeric interpretation of a fixed dataset. They cannot prove how the learner obtained the answers or assess live traffic generation, filtering or live latency. Recompute the answer key if the dataset changes. This exercise requires instructor acceptance before substituting it for any live project requirement.
