# SDN DDoS defense

[![tests](https://github.com/MagnusAsmodiusBane/sdn-ddos-defense/actions/workflows/tests.yml/badge.svg)](https://github.com/MagnusAsmodiusBane/sdn-ddos-defense/actions/workflows/tests.yml)

A software-defined lab network that spots DDoS attacks with an online learner and stops them
at the attacker's own switch port, with a dashboard to watch it happen.

![The dashboard replaying a SYN flood being stopped](docs/demo.gif)

*A recorded run at twice real speed. h5 floods the web server with spoofed SYNs. 1.6 s later
the detector at the core switch raises the alarm, and the controller drops h5's TCP to web at
its own port on s3. The share of web requests answered dips to 56% and is back to 100% within
7 s of the flood's start. s3 still receives the flood, but s1 and s5 no longer carry it.*

**[Watch the replays](https://magnusasmodiusbane.github.io/sdn-ddos-defense/)**: the same
ten-minute scenario with the defense on and off, in your browser.

## How it works

```mermaid
flowchart TB
  subgraph lab ["Mininet lab"]
    direction LR
    hosts["12 hosts: clients and attackers"] --> access["access switches s2-s4"] --> core["core switch s1"] --> s5["s5"] --> servers["web and udpsvc"]
  end
  subgraph controller ["os-ken controller"]
    direction LR
    telemetry["telemetry: 19 features per switch"] --> detector["detector: forest and anomaly score"] --> blocker["blocker"]
  end
  subgraph dashboard ["dashboard"]
    direction LR
    db[("SQLite")] --> api["FastAPI, server-sent events"] --> page["React page, live"]
    db --> export["export_run.py"] --> pages["replays on GitHub Pages"]
  end
  lab -->|"flow and port counters, every second"| controller
  controller -->|"drop rule at the attacker's own port"| lab
  controller --> dashboard
```

- **The lab.** Mininet runs five Open vSwitch switches (OpenFlow 1.3), twelve hosts and two
  servers, with a 20 Mbps link in front of the servers that a flood can fill. Scripted
  scenarios mix normal web, UDP, bulk and ping traffic with SYN, UDP and ICMP floods, some from
  spoofed addresses, low-rate floods from six hosts at once, and flash crowds of legitimate
  users. Every second is labelled with what was going on.
- **Telemetry.** An os-ken controller forwards traffic with one rule per source, destination
  and protocol, and polls every switch's flow and port counters every second. Each poll becomes
  19 features per switch, such as packets/s, new rules/s, packets with no rule, how spread out
  the senders and destinations are, and each protocol's share. They go to SQLite.
- **Detection.** An online ensemble judges the core switch. River's Adaptive Random Forest says
  how much a window looks like the attacks it learned, and a Half-Space Trees anomaly score
  flags what doesn't look like the normal traffic it learned. Either one flags a window, and two
  flagged windows in a row raise the alarm.
- **Response.** While the alarm is on, the controller looks for hosts sending at least 100
  packets/s more than their usual rate, and drops only the attack's traffic, its protocol to
  its target, at each one's own switch port, where a spoofed source address can't hide it. A
  block lifts once its host goes quiet. A packet-in cap, an OpenFlow meter on each switch, keeps
  a flood of new flows from swamping the controller.
- **Dashboard.** A FastAPI service streams the controller's rows to a React page with
  server-sent events. Recorded runs are exported to JSON and replayed by the same page on GitHub
  Pages. See [dashboard/README.md](dashboard/README.md).

## One run with the defense, one without

The demo scenario on seed 15, recorded twice: with the defense, and with the controller only
forwarding traffic and recording it. Both replays are on the site.

| In the scenario | No defense | Detector and targeted blocking |
| --- | --- | --- |
| SYN flood on web from h5, from a spoofed address | 3% of web requests answered | 96% answered: h5 blocked 1.6 s after the flood began |
| UDP flood on udpsvc from h9 and h10 | Every UDP request answered: the flood didn't fill the 20 Mbps link | Both blocked after 1.7 s |
| Flash crowd of 8 hosts, 10 web requests/s each | Every request answered | No alarm, nobody blocked, every request answered |
| ICMP flood on web from h9 and h12, a new fake source on every packet | Up to 16,335 rules on the switches, and the controller at up to 121% of a CPU core | Up to 876 rules and 18% of a core: both blocked after 1.9 s |
| Low-rate UDP flood from 6 hosts, 600 packets/s each | Every UDP request answered | All six blocked after 1.9 s |

No alarm went off outside the attacks, and no normal host was blocked. h1 and h3 browse the
web as well as joining the low-rate flood: their blocks dropped only their UDP to udpsvc, and
every web request was answered. One run is one example; the experiments below measure the same
things across seeds and scenarios.

## Experiments

E1, E2, E3 and E6 use dataset v1: 20 runs (the smoke, demo, mixed and stealth scenarios on
seeds 1 to 5), 3,299 two-second windows at the core switch s1 and 75 attacks. Each leaves one
seed out at a time: the detectors train on four seeds and are tested on the fifth, five times
over, and the tables give the mean over those five. E4 and E5 are live runs on seeds the
detector never saw. Every table and plot is in [docs/results](docs/results), and the scripts
that made them are in [experiments/](experiments).

### E1: which detector works best?

Five detectors on the attack kinds they trained on. The online ones also learn while testing,
from 20% of the test seed's labels, each 30 s late.

| Detector | F1 | Seconds to the first alarm | Flash-crowd windows with an alarm | Windows in the 10 s after an attack with an alarm |
| --- | --- | --- | --- | --- |
| Packets/s threshold | 0.81 | 4.2 | 95% | 8% |
| Entropy of sources and destinations | 0.51 | 13.5 | 68% | 6% |
| Random forest | 1.00 | 3.2 | 0% | 1% |
| Online forest (river's Adaptive Random Forest) | 1.00 | 3.1 | 0% | 1% |
| Online forest and anomaly score | 1.00 | 3.0 | 0.6% | 16% |

On attacks like the ones they learned, the three learned detectors are close to perfect. A
threshold catches attacks too, but it would raise the alarm through almost every flash crowd.
The anomaly score's cost shows in the last column: just after an attack, the leftover flow rules
look unusual.

### E2: what about attacks they never trained on?

The detectors train without any UDP or low-rate attack, so 10 of each test seed's 15 attacks are
new to them. Each held-out seed is replayed in time order.

| Detector | Share of known attacks' windows caught | Share of new attacks' windows caught | Flash-crowd windows with an alarm |
| --- | --- | --- | --- |
| Packets/s threshold | 0.95 | 0.70 | 89% |
| Entropy of sources and destinations | 0.60 | 0.30 | 64% |
| Random forest | 0.96 | 0.03 | 0% |
| Online forest | 0.95 | 0.11 | 6% |
| Online forest and anomaly score | 0.99 | 0.70 | 8% |

The forests miss almost every new attack. The anomaly score catches as much of them as the
threshold does, with 8% of flash-crowd windows flagged against the threshold's 89%, which is why
the controller runs the online forest and the anomaly score together. How much it catches
depends on its cutoff, set at the 99th percentile of the anomaly scores of normal training
windows, leaving out the 10 s after each attack: on held-out seed 1 the cutoff came out at 0.86
and it caught 14% of the new attacks' windows; on seed 2, 0.76 and 84%.

![E2: anomaly scores and every detector's alarms on two held-out seeds](docs/results/e2_timeline.png)

Moving the cutoff trades new attacks caught against flash crowds flagged, held-out seed by seed:

![E2 replayed with other cutoffs](docs/results/e2_cutoffs.png)

### E6: how many labels does online learning need?

E2's test again, with the online detectors given labels for all, 20%, 5% or none of the test
seed's windows, arriving 10, 30 or 60 s late.

![E6: new-attack windows caught for each share of labels and delay](docs/results/e6_labels.png)

With no labels, the online forest learns nothing new and catches none of the new attacks; with
every label 10 s late it catches 71% of their windows. The anomaly score needs no labels: with
it, 70% are caught without any, and 86% with every label 10 s late. Turning off the forest's
drift detection, which replaces trees that stop fitting, drops it to 14% even with every label.
Live, there are no labels, so the controller runs the online forest and the anomaly score as
trained.

### E3: would the alarms block innocent hosts?

Each detector's alarms on the held-out seeds, replayed through the controller's own blocker on
the port counters stored for each run.

| Detector | Attacks blocked | Seconds to block | Innocent hosts blocked per run, in a flash crowd |
| --- | --- | --- | --- |
| Packets/s threshold | 70 of 80 | 3.1 | 10.9 |
| Entropy of sources and destinations | 25 of 80 | 3.7 | 9.6 |
| Random forest | 71 of 80 | 3.2 | 0 |
| Online forest | 71 of 80 | 3.1 | 0 |
| Online forest and anomaly score | 71 of 80 | 3.1 | 0 |

The threshold would block about 11 legitimate clients per flash crowd; the learned detectors
block none. The 9 attacks never blocked are stealth's low-rate SYN flood (100
packets/s) and ICMP flood (30 packets/s from each of two hosts): the alarm was on, but the
blocker only blocks a host sending at least 100 packets/s more than its usual rate. Taking a
host's usual rate from its last 7 calm polls instead of 15 also removed the last innocent blocks,
0.55 per run during attacks, with the same 71 attacks blocked, so the controller now remembers
14 s.

### E4: does blocking help normal users?

The full defense live, against the same scenario with no defense, three runs each on fresh seeds.

| Live runs, mean of 3 | No defense | Targeted blocking |
| --- | --- | --- |
| Web requests answered during the SYN flood (demo, seeds 9 to 11) | 5% | 95% |
| Web requests answered during the UDP flood (mixed, seeds 9 to 11) | 54% | 92% |
| Web requests answered during the SYN flood (mixed) | 6% | 91% |
| Most rules on the switches during the ICMP flood (demo) | 24,273 | 1,311 |
| The controller's highest CPU use during the ICMP flood (demo) | 121% of a core | 12% |
| Innocent hosts blocked (all runs) | - | 0 |

An earlier version blocked everything a blocked host sent. On demo seeds 6 to 8 that cost
legitimate users: 2.3 flash-crowd clients blocked per run, and during the low-rate flood only 56%
of web requests answered, because h1 and h3 browse the web too. Dropping only the attack's
protocol to its target brought both back to none and 100%.

### E5: how often should the controller poll?

The full defense polling the switches every 1, 2 or 5 s, on demo seeds 12 to 14.

| Polling | Seconds to the first block | Web requests answered during the SYN flood | Controller CPU in calm traffic | Most rules, during the ICMP flood |
| --- | --- | --- | --- | --- |
| Every second | 1.9 | 97% | 2% of a core | 1,356 |
| Every 2 s | 3.6 | 89% | 1% | 1,411 |
| Every 5 s | 7.9 | 85% | 0% | 2,701 |

Polling every second blocked twice as fast, for 1 to 3 more points of a CPU core, so the
controller now polls every second. On mixed seeds 9 to 11 it blocked in 1.8 s against 4.0 s, and kept 96% of web
requests through the SYN flood against 91%. At first, judging a host on a single 1 s poll got one
busy flash-crowd client blocked in a third of the runs; judging hosts over their last 2 s brought
that to none.

## Limits

- **Low-rate attackers can't be singled out.** In E3 the alarm stayed on through stealth's
  floods of 30 to 100 packets/s per host, but none of them rose 100 packets/s above its usual
  rate. A lower bar would block flash-crowd clients first: their rates rose by 106 to 225
  packets/s.
- **The anomaly score flags the seconds after an attack.** The leftover flow rules look unusual
  (16% of those windows in E1). No host is sending hard then, so nobody gets blocked: in E4's
  live runs the targeted blocker blocked no innocent host.
- **The detector learned 2 s windows** but now judges 1 s ones. It caught every attack in E5
  with no false block; retraining on 1 s windows would be the next step.
- **Everything runs on one laptop.** Floods are thousands of packets/s from hping3, not line
  rate, and the switches are Open vSwitch in software.

## Run it

Tested on Ubuntu 26.04 under WSL 2 on Windows. The lab and the scenarios need root, through
`sudo`; the controller, the dashboard and the analysis run as you.

1. Install the tools:
   ```
   sudo apt update
   sudo apt install -y mininet openvswitch-switch iperf3 hping3 ethtool python3-yaml curl nodejs npm
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```
2. Under WSL, check that `ps -p 1 -o comm=` prints `systemd`. If it doesn't, add `[boot]` and
   `systemd=true` on two lines to `/etc/wsl.conf`, run `wsl --shutdown` in PowerShell and reopen
   Ubuntu. Then load the kernel modules at every start and turn on Open vSwitch:
   ```
   printf "openvswitch\nsch_htb\nsch_netem\nsch_tbf\n" | sudo tee /etc/modules-load.d/sdn-lab.conf
   sudo systemctl enable --now openvswitch-switch
   ```
3. Get the code, run the tests (they need no Mininet) and build the dashboard's page. Under
   WSL, if npm times out, run `export NODE_OPTIONS=--dns-result-order=ipv4first` first:
   ```
   git clone https://github.com/MagnusAsmodiusBane/sdn-ddos-defense.git
   cd sdn-ddos-defense
   uv run --locked pytest -q
   cd dashboard/web && npm ci && npm run build && cd ../..
   ```
4. Train the detector. Its training data comes from 20 runs (four scenarios, seeds 1 to 5),
   about two hours unattended, with the controller only recording. In one terminal:
   ```
   uv run python run_controller.py
   ```
   and in another:
   ```
   sudo python3 topology/batch.py v1
   uv run python ml/dataset.py data/runs/v1/* --out data/datasets/v1
   uv run python ml/train.py data/datasets/v1
   ```
5. Run the demo with the defense on, in three terminals: the controller with the detector and
   targeted blocking, the dashboard (then open http://localhost:8000), and the scenario.
   ```
   uv run python run_controller.py --model data/models/v1.pkl --respond targeted --packet-in-cap 100
   uv run python run_dashboard.py
   sudo python3 topology/scenario.py scenarios/demo.yaml --seed 15
   ```
   A run takes about 11 minutes and goes into `data/runs/`. To add it to the replay site:
   `uv run python dashboard/export_run.py data/runs/<run>`.

After a crash, `sudo mn -c` clears what Mininet left behind.

## What's where

```
topology/     the Mininet lab, the scenario runner and unattended batches (run with sudo)
traffic/      the normal clients, the servers and the attack tools the scenarios start
scenarios/    the scenarios' timelines, in YAML
controller/   the os-ken apps: forwarding, telemetry, live detection, blocking, the packet-in cap
ml/           the dataset export, the detectors, scoring, training and the live check
experiments/  E1 to E6
dashboard/    the live service, the run exporter and the React page
docs/         the README's GIF, and every experiment's printed tables and plots
tests/        the unit tests, run by GitHub Actions on every push
```

## Author and licence

Swastik Bhardwaj ([MagnusAsmodiusBane](https://github.com/MagnusAsmodiusBane) on GitHub).

Released under the [MIT licence](LICENSE): you may use, modify and share the
code, provided the copyright notice is kept.
