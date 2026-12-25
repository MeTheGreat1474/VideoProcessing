# I2 design B — penalised local-consistency cost

Status: the single declared alternative under §4.3 of
`docs/i2_adaptive_detection_protocol.md`, fixed after design A and its
uniform-cost diagnostic were scored on the six development covers and
before any design-B embedding or confirmation label.

## Why one alternative is tried

Design A (`local-consistency`, quarter-costs in [2, 10]) often used more
flips than the uniform-cost diagnostic: for example Bosphorus 44 vs 38,
Honeybee 46 vs 36, Jockey 46 vs 39, Yacht 58 vs 40, Residential 53 vs 40.
The frozen legacy suite gave best development AUC 0.6111 for A and 0.7222
for uniform; the new morphology suite did not support A (best 0.7778),
while uniform was below the hard limit there (best 0.6806 over directions,
0.6667 for the largest logistic value). Thus A does not meet both
declared detector families, and uniform is only a diagnostic control.

The one permissible alternative retains A's exact candidate sets, parity
matrix, syndrome equations, packet, keys, AEAD, visual path and receiver.
It changes only the additive DP cost to

`weight_i = 16 + (6 + 2*agree_i - available_i)`, hence integer weights
18–26. The base 16 is four original cost units. It puts most emphasis on
using fewer flips while retaining up to a 44% local cost preference,
instead of A's five-fold (2–10) preference. The constant 16 was chosen
from that stated tradeoff before scoring design B; there is no sweep of
constants. A flip not required by the syndrome is still strictly more
expensive than no flip, so the DP remains exact and finite.

## Evaluation and status

The same two frozen detector families and targets apply. Design B is run
on the existing six development covers only. If its best AUC from either
family exceeds 0.700, or engineering checks fail, no adaptive design has
met the development target: stop the detector-resistance claim and do not
inspect confirmation labels. If it meets the target, freeze it and proceed
to the one-shot confirmation specified separately. Uniform remains a
control and cannot be relabelled as adaptive evidence.
