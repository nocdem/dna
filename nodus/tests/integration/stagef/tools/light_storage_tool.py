#!/usr/bin/env python3
"""light_storage_tool.py - two measurements that test_light_storage.sh cannot
make with the shell and sqlite3 alone. Read-only; it touches no node, no file
it is not told to read, and it prints one line per answer.

  span-count FILE
      FILE is a span file of the light node, `span-<low>-<high>.tmp`
      (nodus/src/storage/nodus_span_fill.h, "THE SPOOL": records
      `height u64 BE | length u32 BE | the block's bytes`, descending from
      `high`, no gap). Prints `<records> <lowest height>` for the whole
      records, counted exactly as the program's own indexer does
      (nodus_span_fill.c file_index: record i must carry height high - i,
      a length of at least 1 and a record that fits in the file); a torn
      tail is not counted. Exit 2 when the file name is not a span file.

  ss-bytes FROM_PID TO_PID
      Sum of `bytes_sent` of every TCP connection owned by FROM_PID whose
      other end is a socket owned by TO_PID (`ss -tinpH`, both ends are on
      this machine). Prints the number of bytes FROM_PID has sent to TO_PID
      over its sockets that exist now, and the number of such connections.
      A closed connection is not in the sum, so a caller takes two readings
      and counts a drop as "unknown", never as zero.

HOW IT CAN LIE: `bytes_sent` is the TCP counter of the socket (all bytes of
the encrypted 4004 stream, not only file pieces); a reading is a floor of
what was sent while the connection lived.
"""
import re
import subprocess
import sys


def span_count(path):
    m = re.search(r"span-(\d+)-(\d+)\.tmp$", path)
    if not m:
        print("not a span file name: %s" % path, file=sys.stderr)
        return 2
    low, high = int(m.group(1)), int(m.group(2))
    with open(path, "rb") as f:
        data = f.read()
    pos, n = 0, 0
    while n < high - low and pos + 12 <= len(data):
        h = int.from_bytes(data[pos:pos + 8], "big")
        ln = int.from_bytes(data[pos + 8:pos + 12], "big")
        if h != high - n or ln == 0 or pos + 12 + ln > len(data):
            break
        pos += 12 + ln
        n += 1
    print("%d %d" % (n, high - n + 1 if n else high + 1))
    return 0


SOCK = re.compile(r"^\S+\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+(.*)$")


def ss_bytes(from_pid, to_pid):
    out = subprocess.run(["ss", "-tinpH"], capture_output=True, text=True,
                         check=True).stdout.splitlines()
    socks = {}
    i = 0
    while i < len(out):
        m = SOCK.match(out[i].strip())
        if m:
            local, peer, rest = m.group(1), m.group(2), m.group(3)
            info = out[i + 1] if i + 1 < len(out) else ""
            pids = set(int(x) for x in re.findall(r"pid=(\d+)", rest))
            sent = re.search(r"bytes_sent:(\d+)", info)
            socks[(local, peer)] = (pids, int(sent.group(1)) if sent else 0)
            i += 2
        else:
            i += 1
    total, conns = 0, 0
    for (local, peer), (pids, sent) in socks.items():
        other = socks.get((peer, local))
        if from_pid in pids and other is not None and to_pid in other[0]:
            total += sent
            conns += 1
    print("%d %d" % (total, conns))
    return 0


def main(argv):
    if len(argv) == 3 and argv[1] == "span-count":
        return span_count(argv[2])
    if len(argv) == 4 and argv[1] == "ss-bytes":
        return ss_bytes(int(argv[2]), int(argv[3]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
