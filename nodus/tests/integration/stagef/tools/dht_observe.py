#!/usr/bin/env python3
"""Stores, reads and counts DHT records of a running harness network.

Called by stagef_net.sh:
  dht_observe.py RUN_DIR SIZE "RUNNING NODES" NODUS_CLI COMMAND [N]
Commands: put N | copies | readall | complete. The records stored so far (name
and key) are kept in RUN_DIR/dht_records.json. Holders are read from the nodes'
own dht.db files (records past their end time are left out, as the node leaves
them out), the 8 closest nodes are computed here (XOR of node id and key). `complete` is `copies` with a verdict: exit 1 unless every record is on
all of its 8 closest running nodes. `put` exits 1 when a store is not STORED.
"""
import collections
import concurrent.futures
import fcntl
import json
import os
import random
import sqlite3
import subprocess
import sys
import threading
import time

K = 8
WORKERS = 8
RUN_DIR, SIZE, RUNNING, CLI, COMMAND = sys.argv[1:6]
NODES = range(1, int(SIZE) + 1)
UP = [int(n) for n in RUNNING.split()]
STATE = f'{RUN_DIR}/dht_records.json'
IDENT = f'{RUN_DIR}/v2user/identity'
# One command per node at a time, and one observer per network. Every command uses the same
# identity, and a node keeps at most 4 sessions of one identity: the fifth ends the oldest
# (NODUS_MAX_SESSIONS_PER_IDENTITY, nodus/src/server/nodus_server.h), whose command then fails
# although nothing is wrong with the DHT.
GATE = {n: threading.Lock() for n in NODES}
LOCK = open(f'{RUN_DIR}/dht_observe.lock', 'w')
fcntl.flock(LOCK, fcntl.LOCK_EX)


def state():
    """next: the number of the next record name; a name is never used twice."""
    if not os.path.exists(STATE):
        return {'next': 0, 'records': {}}
    with open(STATE) as f:
        return json.load(f)


def records():
    return state()['records']


def cli(node, *args):
    port = str(14001 + (node - 1) * 10)
    with GATE[node]:
        r = subprocess.run([CLI, '-i', IDENT, '-s', '127.0.0.1', '-p', port, *args],
                           capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def node_ids():
    ids = {}
    for n in NODES:
        with open(f'{RUN_DIR}/node{n}/identity/nodus.fp') as f:
            ids[n] = int(f.read().strip()[:128], 16)
    return ids


def holders():
    held = collections.defaultdict(set)
    now = int(time.time()).to_bytes(8, 'big')      # stored as 8 bytes, big-endian
    for n in NODES:
        path = f'{RUN_DIR}/node{n}/data/dht.db'
        if not os.path.exists(path):
            continue
        db = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=5)
        for (key,) in db.execute(
                'SELECT hex(rkey) FROM records WHERE kind = 1'
                ' AND (end_time = ? OR end_time > ?)', (bytes(8), now)):
            held[key.lower()].add(n)
        db.close()
    return held


def spread(values):
    """'8:240 7:3' — 240 records with 8, 3 with 7."""
    return ' '.join(f'{v}:{c}' for v, c in sorted(collections.Counter(values).items()))


def put(count):
    st = state()
    rec, first = st['records'], st['next']
    st['next'] += count

    def one(i):
        name = f'rec-{first + i}'
        rc, out = cli(UP[i % len(UP)], 'put', '--ttl', '864000', name, f'value of {name}')
        key = next((w[4:] for w in out.split() if w.startswith('key=')), None)
        line = next((l for l in out.splitlines() if l.startswith(
            ('STORED', 'NOT STORED', 'STALE', 'REFUSED', 'COULD NOT'))), out[-200:])
        return name, rc, key, line

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as ex:
        results = list(ex.map(one, range(count)))
    for name, rc, key, _ in results:
        if rc == 0 and key:
            rec[name] = key
    with open(STATE, 'w') as f:
        json.dump(st, f)
    for (rc, line), c in collections.Counter((r[1], r[3]) for r in results).items():
        print(f'{c} x exit {rc}: {line}')
    return all(rc == 0 and key for _, rc, key, _ in results)


def copies():
    keys = list(records().values())
    held, ids, up = holders(), node_ids(), set(UP)
    near = {k: set(sorted(UP, key=lambda n: ids[n] ^ int(k, 16))[:K]) for k in keys}
    print(f'running nodes {len(UP)}, records {len(keys)}; below: copies:records')
    print('  in all files, stopped nodes too :', spread(len(held[k]) for k in keys))
    print('  on the closest 8 running nodes  :', spread(len(held[k] & near[k]) for k in keys))
    print('  on other running nodes, surplus :', spread(len((held[k] & up) - near[k]) for k in keys))
    print('  records per node:', ' '.join(f'{n}={sum(n in held[k] for k in keys)}' for n in NODES))
    return bool(keys) and all(near[k] <= held[k] for k in keys)


def readall():
    rnd = random.Random(7)
    work = [(name, rnd.choice(UP)) for name in records()]

    def one(item):
        name, node = item
        rc, out = cli(node, 'get', name)
        right = any(l.startswith('  writer=') and l.partition(')=')[2] == f'value of {name}'
                    for l in out.splitlines())
        return rc == 0 and right, name, node, rc, out

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as ex:
        results = list(ex.map(one, work))
    good = sum(r[0] for r in results)
    print(f'reads through random running nodes: {good} of {len(results)} right')
    for ok, name, node, rc, out in results:
        if not ok:
            print(f'  WRONG: {name} through node{node}: exit {rc}')
            # what the command said, without the client's log lines, unless that is all
            said = [l for l in out.splitlines() if l[:1] != '[' and not l.startswith('kind=')]
            print('    ' + '\n    '.join((said or out.splitlines())[-3:]))
    return bool(results) and good == len(results)


if not UP:
    sys.exit('no node is running')
if COMMAND == 'put':
    if len(sys.argv) != 7 or not sys.argv[6].isdigit() or int(sys.argv[6]) < 1:
        sys.exit('put needs a number of records')
    ok = put(int(sys.argv[6]))
elif COMMAND == 'copies':
    copies()
    ok = True
elif COMMAND == 'complete':
    ok = copies()
    print('every record is on its 8 closest running nodes' if ok
          else 'NOT every record is on its 8 closest running nodes')
elif COMMAND == 'readall':
    ok = readall()
else:
    sys.exit(f'unknown command {COMMAND}')
sys.exit(0 if ok else 1)
