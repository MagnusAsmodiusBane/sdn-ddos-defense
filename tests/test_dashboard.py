"""Phase 6: the dashboard's service and the run exporter (dashboard/)."""
import asyncio
import importlib
import json
import os
import sys
import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from controller.store import FEATURE_COLUMNS, Store
from dashboard import export_run
from dashboard.api.lab import host_ip, host_name, lab_map
from dashboard.api.main import create_app, stream
from dashboard.api.rows import TABLES, Reader, decode_cursor, encode_cursor
from dashboard.api.run_log import RunTail

REPO = Path(__file__).resolve().parent.parent
T0 = 1_800_000_000.0
SESSION = {"poll": 1.0, "model": "data/models/none.pkl", "switch": 1, "respond": "targeted", "rise": 100.0,
           "protect": "10.0.0.100,10.0.0.101", "packet_in_cap": 100.0, "usual_polls": 14}


def poll(store, t, dpid=1, pkts=100.0, rx=10.0):
    """One poll of a switch: a feature row and one port's rates."""
    row = dict.fromkeys(FEATURE_COLUMNS, 0.0)
    row.update(time=t, dpid=dpid, pkts_per_s=pkts, active_flows=12.0, interval=1.0)
    store.add(row, [{"time": t, "dpid": dpid, "port": 2, "rx_packets": rx, "tx_packets": 1.0, "rx_bytes": 0,
                     "tx_bytes": 0, "rx_dropped": 0, "tx_dropped": 0}])


def block(store, t, action="block", ip="10.0.0.5"):
    store.add_action({"time": t, "dpid": 3, "port": 2, "mac": "", "ip": ip, "action": action, "rate": 1012.4,
                      "baseline": 2.0, "what": "tcp to 10.0.0.100"})


def rows_of(batch, table):
    """A table's rows as dicts."""
    return [dict(zip(batch[table]["columns"], row)) for row in batch[table]["rows"]]


# ---- The lab map

def mininet_ports(links, switches):
    """Each link's ports, numbered as Mininet's Topo.addPort numbers them: from 1 on a switch
    (0 on a host), in the order the node's links were added."""
    count, ports = {}, []
    for a, b in links:
        pa = count.get(a, 0) + (a in switches)
        pb = count.get(b, 0) + (b in switches)
        count[a], count[b] = count.get(a, 0) + 1, count.get(b, 0) + 1
        ports.append((a, pa, b, pb))
    return ports


def test_lab_map_matches_topology_lab(monkeypatch):
    """lab_map mirrors topology/lab.py: built with a stand-in for Mininet, LabTopo's links get the
    ports the map says."""
    class Topo:
        def __init__(self):
            self.switches, self.hosts, self.links = [], {}, []
            self.build()

        def addSwitch(self, name, **_):
            self.switches.append(name)
            return name

        def addHost(self, name, **params):
            self.hosts[name] = params
            return name

        def addLink(self, a, b, **_):
            self.links.append((a, b))

    names = {"mininet": {}, "mininet.cli": {"CLI": None}, "mininet.link": {"TCLink": None},
             "mininet.log": {"info": None, "setLogLevel": None}, "mininet.net": {"Mininet": None},
             "mininet.node": {"OVSSwitch": None, "RemoteController": None}, "mininet.topo": {"Topo": Topo}}
    for name, attributes in names.items():
        monkeypatch.setitem(sys.modules, name, types.SimpleNamespace(**attributes))
    monkeypatch.syspath_prepend(str(REPO / "topology"))
    monkeypatch.delitem(sys.modules, "lab", raising=False)
    topo = importlib.import_module("lab").LabTopo()

    built = {}
    for a, pa, b, pb in mininet_ports(topo.links, set(topo.switches)):
        switch, port, other = (a, pa, b) if a in topo.switches and (b not in topo.switches or a != "s1") else (b, pb, a)
        built[frozenset((a, b))] = (int(switch[1:]), port)
    drawn = {frozenset((l["a"], l["b"])): (l["dpid"], l["port"]) for l in lab_map()["links"]}
    assert drawn == built
    for node in lab_map()["nodes"]:
        if node["kind"] != "switch":
            assert topo.hosts[node["id"]]["ip"] == node["ip"] + "/24"


def test_the_pages_test_fixture_is_the_lab_map():
    """dashboard/web/src/test/lab.json, which the page's tests use, is lab_map() as it is now."""
    assert json.loads((REPO / "dashboard/web/src/test/lab.json").read_text()) == lab_map()


def test_host_names_and_addresses():
    assert (host_ip("h5"), host_ip("web"), host_ip("udpsvc")) == ("10.0.0.5", "10.0.0.100", "10.0.0.101")
    assert [host_name(ip) for ip in ("10.0.0.12", "10.0.0.101", "10.0.0.250", "8.8.8.8")] == \
        ["h12", "udpsvc", "10.0.0.250", "8.8.8.8"]


# ---- Reading the controller's database

def test_between_shifts_rounds_and_finds_the_settings(tmp_path):
    store = Store(tmp_path / "t.sqlite")
    store.add_session({"time": T0 - 50, **SESSION})
    for t in (T0 - 10, T0, T0 + 1.23456, T0 + 20):
        poll(store, t, pkts=123.456)
    reader = Reader(tmp_path / "t.sqlite")
    assert reader.open()
    batch, settings = reader.between(T0 - 1, T0 + 10, shift=-T0)
    assert [r["time"] for r in rows_of(batch, "features")] == [0.0, 1.235]
    assert rows_of(batch, "features")[0]["pkts_per_s"] == 123.5 and rows_of(batch, "features")[0]["dpid"] == 1
    assert [r["time"] for r in rows_of(batch, "ports")] == [0.0, 1.235]
    assert batch["sessions"]["rows"] == []  # the controller started before
    assert settings == {"time": T0 - 50, **SESSION}


def test_since_then_after_gives_every_row_once(tmp_path):
    store = Store(tmp_path / "t.sqlite")
    now = time.time()
    store.add_session({"time": now - 4000, **SESSION})
    block(store, now - 1000, ip="10.0.0.9")  # too long ago to be on still
    block(store, now - 700)  # before the backlog, but a block can still be on: it lasts up to 300 s
    poll(store, now - 700)
    poll(store, now - 5)
    reader = Reader(tmp_path / "t.sqlite")
    reader.open()
    batch, cursor = reader.since(now - 600)
    assert len(batch["features"]["rows"]) == 1
    assert [r["ip"] for r in rows_of(batch, "actions")] == ["10.0.0.5"]
    assert len(batch["sessions"]["rows"]) == 1  # the one in force, from long before
    poll(store, now)
    block(store, now, "unblock")
    batch, cursor = reader.after(cursor)
    assert len(batch["features"]["rows"]) == 1 and rows_of(batch, "actions")[0]["action"] == "unblock"
    batch, _ = reader.after(cursor)
    assert not any(t["rows"] for t in batch.values())


def test_a_database_from_older_code_reads_with_blanks(tmp_path):
    """No sessions or detections table yet, and actions without "what": the page gets None there."""
    import sqlite3
    path = tmp_path / "old.sqlite"
    db = sqlite3.connect(path)
    db.execute(f"CREATE TABLE features ({', '.join(FEATURE_COLUMNS)})")
    db.execute("CREATE TABLE actions (time, dpid, port, mac, ip, action, rate, baseline)")
    db.execute(f"INSERT INTO features ({', '.join(FEATURE_COLUMNS)}) VALUES ({', '.join('?' * len(FEATURE_COLUMNS))})",
               [T0, 1, *[1.0] * (len(FEATURE_COLUMNS) - 2)])
    db.execute("INSERT INTO actions VALUES (?, 3, 2, '', '10.0.0.5', 'block', 1000, 2)", (T0,))
    db.commit()
    reader = Reader(path)
    reader.open()
    batch, settings = reader.between(T0 - 1, T0 + 1)
    assert settings is None and batch["sessions"]["rows"] == [] and batch["ports"]["rows"] == []
    assert rows_of(batch, "actions")[0]["what"] is None
    assert batch["actions"]["columns"] == list(TABLES["actions"])
    _, cursor = reader.since(T0 - 10)
    assert cursor == {"features": 1, "ports": 0, "detections": 0, "actions": 1, "sessions": 0}


def test_a_new_database_in_the_old_ones_place_is_noticed(tmp_path):
    path = tmp_path / "t.sqlite"
    Store(path).db.close()
    reader = Reader(path)
    assert reader.open() and not reader.open()
    Store(tmp_path / "new.sqlite").db.close()
    os.replace(tmp_path / "new.sqlite", path)  # say, the old one moved aside and the controller started afresh
    assert reader.open()
    path.unlink()
    assert not reader.open() and reader.db is None


def test_cursors_survive_the_trip_through_an_event_id():
    cursor = {"features": 5, "ports": 22, "detections": 3, "actions": 0, "sessions": 1}
    assert decode_cursor(encode_cursor(cursor)) == cursor
    for bad in (None, "", "features:5", "features:x;ports:1;detections:1;actions:1;sessions:1",
                "features:-1;ports:1;detections:1;actions:1;sessions:1"):
        assert decode_cursor(bad) is None


# ---- The run going on

def write_run(folder, *, started=True, finished=False, lines=(), age=0.0):
    (folder / "normal").mkdir(parents=True)
    if started:
        (folder / "started.json").write_text(json.dumps({"scenario": {"name": "demo"}, "start_time": T0}))
    if finished:
        (folder / "run.json").write_text("{}")
    log = folder / "normal" / "http_h1.csv"
    log.write_text("time,outcome,latency_ms\n" + "".join(lines))
    (folder / "normal" / "bulk_h8.json").write_text("{}")  # not a request log
    if age:
        os.utime(log, (time.time() - age, time.time() - age))
    return log


def test_the_run_tail_reads_the_run_going_on_as_it_grows(tmp_path):
    write_run(tmp_path / "demo-seed2-cut-off", lines=["1.0,ok,2.0\n"], age=600)
    assert RunTail(tmp_path).read()["run"] is None  # its logs stopped changing long ago
    log = write_run(tmp_path / "batch" / "demo-seed3-now", lines=["10.0,ok,2.0\n", "10.5,timeout,0.0\n", "11.0,o"])
    write_run(tmp_path / "demo-seed1-done", finished=True, lines=["1.0,ok,2.0\n"])  # newer, but it has ended
    tail = RunTail(tmp_path)
    news = tail.read()
    assert news["run"] == "demo-seed3-now" and news["changed"] and news["started"]["start_time"] == T0
    assert news["rows"] == [[10.0, "web", 1], [10.5, "web", 0]]  # the last line is still being written
    with open(log, "a") as f:
        f.write("k,3.0\n")
    (tmp_path / "batch" / "demo-seed3-now" / "normal" / "udp_h4.csv").write_text("time,outcome,latency_ms\n12,ok,1\n")
    news = tail.read()
    assert not news["changed"] and news["started"] is None
    assert news["rows"] == [[11.0, "web", 1], [12.0, "udp", 1]]
    (tmp_path / "batch" / "demo-seed3-now" / "run.json").write_text("{}")  # it ended
    news = tail.read(time.time() + 5)
    assert news["changed"] and news["run"] is None and news["rows"] == []


# ---- The service

def events(response, count):
    """The first `count` server-sent events: (event, id, data)."""
    found, block = [], {}
    for line in response.iter_lines():
        if line == "":
            if "event" in block:
                found.append((block["event"], block.get("id"), json.loads(block["data"])))
                if len(found) == count:
                    break
            block = {}
        elif not line.startswith(":"):
            key, _, value = line.partition(": ")
            block[key] = value
    return found


def test_the_stream_sends_the_backlog_then_new_rows_and_resumes_where_it_left(tmp_path):
    store = Store(tmp_path / "t.sqlite")
    now = time.time()
    store.add_session({"time": now - 30, **SESSION})
    poll(store, now - 10)
    write_run(tmp_path / "runs" / "demo-seed1-now", lines=[f"{now:.3f},ok,2.0\n"])
    client = TestClient(create_app(tmp_path / "t.sqlite", tmp_path / "runs", every_s=0.01))
    assert client.get("/api/hello").json()["live"] is True
    with client.stream("GET", "/api/stream") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        (hello, _, data), (rows, cursor, batch), (run, _, started), (requests, _, logged) = events(r, 4)
    assert (hello, rows, run, requests) == ("hello", "rows", "run", "requests")
    assert data["topology"] == lab_map()
    assert len(batch["tables"]["features"]["rows"]) == 1 and len(batch["tables"]["sessions"]["rows"]) == 1
    assert batch["models"] == {"data/models/none.pkl": {"path": "data/models/none.pkl", "cutoff": None, "about": None}}
    assert started == {"name": "demo-seed1-now", "scenario": {"name": "demo"}, "start_time": T0}
    assert logged["rows"] == [[round(now, 3), "web", 1]]
    poll(store, now)
    with client.stream("GET", "/api/stream", headers={"Last-Event-ID": cursor}) as r:
        found = events(r, 2)
    assert found[1][0] == "rows" and len(found[1][2]["tables"]["features"]["rows"]) == 1  # only the new row
    assert found[1][2]["tables"]["features"]["rows"][0][0] == round(now, 3)


def test_the_stream_waits_for_a_database_that_isnt_there_yet(tmp_path):
    client = TestClient(create_app(tmp_path / "none.sqlite", every_s=0.01))
    assert client.get("/api/hello").json()["db_exists"] is False
    with client.stream("GET", "/api/stream") as r:
        assert [e for e, _, _ in events(r, 2)] == ["hello", "waiting"]


def run_stream(db, looks, before_each=None):
    """Everything stream() sends in its first `looks` looks at the database, calling
    before_each(look) before each one."""
    sent, seen = [], {"looks": 0}

    async def gone():
        if before_each:
            before_each(seen["looks"])
        seen["looks"] += 1
        return seen["looks"] > looks

    async def collect():
        async for chunk in stream(db, None, None, every_s=0, is_disconnected=gone):
            sent.append(chunk)

    asyncio.run(collect())
    return [line[len("event: "):] for chunk in sent for line in chunk.splitlines() if line.startswith("event: ")]


def test_the_stream_says_once_that_it_waits_and_starts_afresh_on_a_new_database(tmp_path):
    db = tmp_path / "t.sqlite"

    def controller(look):
        if look == 3:  # the controller starts
            poll(Store(db), time.time())
        if look == 6:  # it's stopped, its database moved aside, and it starts again
            os.replace(db, tmp_path / "old.sqlite")
            for extra in ("-wal", "-shm"):
                Path(f"{db}{extra}").unlink(missing_ok=True)
            poll(Store(db), time.time())

    assert run_stream(db, 8, controller) == ["hello", "waiting", "rows", "reset", "rows"]


def test_the_page_or_how_to_build_it(tmp_path):
    web = tmp_path / "web"
    (web / "public" / "runs").mkdir(parents=True)
    (web / "public" / "runs" / "index.json").write_text('{"runs": []}')
    client = TestClient(create_app(tmp_path / "t.sqlite", web=web))
    assert "npm run build" in client.get("/").text
    assert client.get("/runs/index.json").json() == {"runs": []}
    (web / "dist").mkdir()
    (web / "dist" / "index.html").write_text("<!doctype html><title>page</title>")
    assert "<title>page</title>" in TestClient(create_app(tmp_path / "t.sqlite", web=web)).get("/").text


# ---- Exporting a run for the replay site

def recorded_run(tmp_path):
    """A 60 s run with a SYN flood from 20 s to 40 s, its rows, blocks and request logs."""
    run = tmp_path / "runs" / "demo-seed4-20261221-101500"
    (run / "normal").mkdir(parents=True)
    scenario = {"name": "demo", "duration": 60, "seed": 4,
                "events": [{"start": 20, "end": 40, "attack": "syn", "from": ["h5"], "target": "web", "rate": 1000}]}
    (run / "run.json").write_text(json.dumps({"scenario": scenario, "start_time": T0, "end_time": T0 + 60,
                                              "git": {"commit": "abc1234", "uncommitted_changes": False},
                                              "failed_processes": []}))
    (run / "labels.csv").write_text("start_s,end_s,start_time,end_time,label,tag\n0,20,0,0,normal,\n"
                                    "20,40,0,0,syn,\n40,60,0,0,normal,\n")
    (run / "normal" / "http_h1.csv").write_text("time,outcome,latency_ms\n" + "".join(
        f"{T0 + t + 0.5:.3f},{'timeout' if 20 <= t < 22 else 'ok'},3.0\n" for t in range(60)))
    (run / "normal" / "udp_h4.csv").write_text("time,outcome,latency_ms\n" + "".join(
        f"{T0 + t + 0.25:.3f},ok,1.0\n" for t in range(0, 60, 2)))
    store = Store(tmp_path / "t.sqlite")
    store.add_session({"time": T0 - 100, **SESSION})
    for t in range(-20, 120):
        poll(store, T0 + t)
    block(store, T0 + 21.5)
    block(store, T0 + 41.5, "unblock")
    return run


def test_export_writes_what_the_page_plays_back(tmp_path):
    run = recorded_run(tmp_path)
    reader = Reader(tmp_path / "t.sqlite")
    reader.open()
    entry = export_run.export(run, reader, tmp_path / "out")
    data = json.loads((tmp_path / "out" / entry["file"]).read_text())
    times = [r[0] for r in data["tables"]["features"]["rows"]]
    assert times[0] == -5 and times[-1] == 90  # from 5 s before the start to 30 s after the end
    assert [r["time"] for r in rows_of(data["tables"], "actions")] == [21.5, 41.5]
    assert data["stretches"][1] == {"start": 20.0, "end": 40.0, "label": "syn", "tag": ""}
    assert data["requests"]["web"][19:23] == [[1, 1], [0, 1], [0, 1], [1, 1]]
    assert data["requests"]["udp"][:3] == [[1, 1], [0, 0], [1, 1]] and len(data["requests"]["web"]) == 60
    assert data["settings"] == {"time": T0 - 100, **SESSION} and data["topology"] == lab_map()
    assert data["defense"] == "Detector and targeted blocking"
    assert data["defense_detail"] == ("Polls the switches every 1 s. Blocks a host sending 100 packets/s more than its "
                                      "usual rate over the last 14 s. Never blocks web or udpsvc. Caps packet-ins at "
                                      "100/s per switch.")
    assert data["model"]["cutoff"] is None  # no such model file: the page draws no cutoff line
    assert entry["title"] == "Demo, seed 4: detector and targeted blocking" and data["format"] == 1


def test_a_run_the_database_has_no_rows_from_is_skipped(tmp_path):
    run = recorded_run(tmp_path)
    reader = Reader(tmp_path / "other.sqlite")
    Store(tmp_path / "other.sqlite")
    reader.open()
    assert export_run.export(run, reader, tmp_path / "out").startswith("the database has no rows from it")
    (run / "labels.csv").unlink()
    assert export_run.export(run, reader, tmp_path / "out") == "no labels.csv (was the run stopped early?)"


def test_the_index_lists_runs_in_the_order_first_exported(tmp_path, monkeypatch, capsys):
    run = recorded_run(tmp_path)
    second = tmp_path / "runs" / "demo-seed4-20261221-103000"
    second.mkdir()
    for name in ("run.json", "labels.csv"):
        (second / name).write_text((run / name).read_text())
    out = tmp_path / "out"

    def export(*args):
        monkeypatch.setattr(sys, "argv", ["export_run.py", *map(str, args), "--db", str(tmp_path / "t.sqlite"),
                                          "--out", str(out)])
        export_run.main()
        return [r["name"] for r in json.loads((out / "index.json").read_text())["runs"]]

    assert export(second) == [second.name]
    assert export(run, second) == [second.name, run.name]
    monkeypatch.setattr(sys, "argv", ["export_run.py", str(run), "--title", "Defense on", "--db",
                                      str(tmp_path / "t.sqlite"), "--out", str(out)])
    export_run.main()
    runs = json.loads((out / "index.json").read_text())["runs"]
    assert [(r["name"], r["title"]) for r in runs][1] == (run.name, "Defense on")
    with pytest.raises(SystemExit):
        export(tmp_path / "runs" / "missing")
    assert "skipped missing: no run.json" in capsys.readouterr().out


def test_defense_in_words():
    assert export_run.defense_of(None)[0] == "Defense not recorded"
    off = {**SESSION, "model": "", "respond": "", "packet_in_cap": 0.0}
    assert export_run.defense_of(off) == ("No defense", "Polls the switches every 1 s.")
    assert export_run.defense_of({**SESSION, "respond": ""})[0] == "Detector only, no blocking"
