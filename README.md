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
every web request was answered. One run is one example; the experiments in
[experiments/](experiments) measure the same things across seeds and scenarios.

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
tests/        the unit tests, run by GitHub Actions on every push
```
