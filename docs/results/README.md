# Results

What the experiments printed, and their plots, as they ran on the lab machine. The scripts are in
[experiments/](../../experiments); the paths at the end of each table point to where it wrote its
files there. The main [README](../../README.md) sums them up.

| File | What it holds | Runs |
| --- | --- | --- |
| e1_tables.txt | E1: five detectors on attack kinds they trained on | dataset v1: 20 runs, seeds 1 to 5 |
| e2_tables.txt, e2_timeline.png | E2: the same detectors on UDP and low-rate attacks they never trained on | dataset v1 |
| e2_cutoffs.txt, e2_cutoffs.png | E2 replayed with other cutoffs for the anomaly score | dataset v1 |
| e3_tables.txt | E3: each detector's alarms replayed through the blocker, with a sweep of the blocker's memory (15 polls when it ran) | dataset v1 |
| e4_demo_seeds6-8.txt | E4: no defense, blocking everything a host sends, and targeted blocking, polling every 2 s | demo, seeds 6 to 8 |
| e4_demo_seeds9-11.txt | E4: no defense and targeted blocking | demo, seeds 9 to 11 |
| e4_mixed_seeds9-11.txt | E4: no defense and targeted blocking with a 7-poll memory | mixed, seeds 9 to 11 |
| e5_demo_seeds12-14.txt | E5: targeted blocking polling every 1, 2 and 5 s | demo, seeds 12 to 14 |
| e5_mixed_seeds9-11_one_poll.txt | E5: every 1 s against every 2 s, judging each host on its last poll | mixed, seeds 9 to 11 |
| e5_mixed_seeds9-11.txt | E5: the same, judging each host over its last 2 s, as the controller now does | mixed, seeds 9 to 11 |
| e6_tables.txt, e6_labels.png | E6: E2's test with labels for more or fewer windows, sooner or later | dataset v1 |
