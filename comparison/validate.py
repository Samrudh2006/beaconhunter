import sys
sys.path.insert(0, '/workspace/beaconhunter')
from comparison import rita_port as r

cases = [
    ([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 1.0),
    ([1517338924 + 60 * i for i in range(10)], 1.0),
    ([1517338924, 1517339022, 1517339121, 1517339220, 1517339320,
      1517339420, 1517339520, 1517339621, 1517339722, 1517339824], 0.995),
]
for ts, want in cases:
    got, _ = r.timestamp_score(ts)
    print('ts score', got, 'want', want, 'OK' if abs(got - want) < 1e-9 else 'MISMATCH')
print('weighted', r.score_beacon([1000 + 60 * i for i in range(40)], [120] * 40, 1000, 1000 + 3600).to_dict())
