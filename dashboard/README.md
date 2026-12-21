# Dashboard

Two ways to watch the defense, with the same React page:

- **Live**, beside the controller. `run_dashboard.py` streams what the controller writes to
  `data/telemetry.sqlite` to the page as it writes it, with the scenario run going on.
- **Replays** of recorded runs, as a static site that GitHub Pages can host.
  `dashboard/export_run.py` turns a run into a JSON file the page plays back.

The page shows the network at the moment shown (each link as wide as its traffic, the
scenario's attack traffic in red up to where a block drops it, a no-entry sign on each blocked
host's link), what the controller is doing in one line, and over time: what happened, each
switch's traffic, the detector's verdicts and how many of the normal clients' requests were
answered. A table view sits behind every chart.

## Build the page

Once, and again after changing it. It needs Node.js 20.19 or newer (Ubuntu 26.04's is 22):

    sudo apt install -y nodejs npm
    cd dashboard/web && npm ci && npm run build

Under WSL, npm can time out trying the registry over IPv6. Have Node try IPv4 first, in every
new terminal too:

    echo 'export NODE_OPTIONS=--dns-result-order=ipv4first' >> ~/.bashrc && source ~/.bashrc

## Watch live

Start the controller, then the dashboard, then open http://localhost:8000:

    uv run python run_dashboard.py

A run started with `topology/scenario.py` or `topology/batch.py` shows up by itself: its
ground truth from `started.json`, its clients' requests from `normal/*.csv`.

## Export a run for the replay site

    uv run python dashboard/export_run.py data/runs/<run> [--title "Demo with the defense on"]

This writes `dashboard/web/public/runs/<run>.json` and lists it in `runs/index.json`, which
the page's run picker reads; the page opens the first run listed. The live service serves
the exported runs too, without building again.

## Work on the page

    cd dashboard/web
    npm run dev       # a page that reloads as you edit; /api goes to run_dashboard.py
    npm test          # the data code's tests
    npm run lint

## How it fits together

    run_dashboard.py          starts the service (uvicorn)
    dashboard/api/main.py     FastAPI: /api/hello, /api/stream (server-sent events), the page
    dashboard/api/rows.py     reads the controller's tables: a stretch of time, or what's new
    dashboard/api/run_log.py  finds the run going on and reads its logs as they grow
    dashboard/api/lab.py      the lab map, and the switch port that counts each link's packets
    dashboard/export_run.py   a recorded run as one JSON file
    dashboard/web/src/lib     the page's store and what it works out from it (tested)
    dashboard/web/src/components  the map, the charts, the controls and the event log

The stream's events carry an id: the last row read from each table. A browser that loses the
connection sends it back when it reconnects, so it gets each row once.
