#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""REQ: OPS-903 (T43.2) - a client of the update helper's two sockets for deploy/systemd/e2e.sh.

The node's own side of the sockets is T43.4's; until then this stands in for it on the systemd
runner. Every command prints one line the test reads:

  ask SOCK LINE [WAIT]   one request: "ANSWER <line>", "CLOSED" (the connection ended with no
                         answer), "TIMEOUT" (nothing within WAIT s, default 15; exit 3) or
                         "REFUSED <error>" (the connect failed; exit 2)
  hold SOCK SECS         connects, prints "HELD", sends nothing for SECS s, then closes
  burst SOCK N LINE      N connections opened at once, then LINE on each, then every answer read
                         (at most 30 s in all): "answered=A closed=C refused=R timeout=T"
  pace SOCK N SECS LINE  N connections spread evenly over SECS s, each sending LINE and closing
                         at once: "connected=C refused=R elapsed=E"
"""

import socket
import sys
import time


def connect(path, timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
    except OSError:
        s.close()
        raise
    return s


def send(s, line):
    """The line with its newline; False when the peer already closed the connection."""
    try:
        s.sendall(line.encode() + b"\n")
        return True
    except OSError:
        return False


def read_to_end(s, deadline):
    """Everything until the peer closes: (bytes, ended). `ended` is False on a timeout."""
    out = b""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return out, False
        s.settimeout(left)
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            return out, False
        except OSError:
            # A reset is the peer closing too.
            return out, True
        if not chunk:
            return out, True
        out += chunk


def ask(path, line, wait=15.0):
    try:
        s = connect(path)
    except OSError as e:
        print("REFUSED %s" % e)
        return 2
    send(s, line)
    out, ended = read_to_end(s, time.monotonic() + wait)
    s.close()
    text = out.decode("utf-8", "replace").strip()
    if text:
        print("ANSWER %s" % text)
        return 0
    if not ended:
        print("TIMEOUT")
        return 3
    print("CLOSED")
    return 0


def hold(path, secs):
    try:
        s = connect(path)
    except OSError as e:
        print("REFUSED %s" % e)
        return 2
    print("HELD", flush=True)
    time.sleep(secs)
    s.close()
    return 0


def burst(path, n, line):
    socks, refused = [], 0
    for _ in range(n):
        try:
            socks.append(connect(path))
        except OSError:
            refused += 1
    live = [s for s in socks if send(s, line)]
    closed = len(socks) - len(live)
    answered = timeout = 0
    deadline = time.monotonic() + 30
    for s in live:
        out, ended = read_to_end(s, deadline)
        if out.strip():
            answered += 1
        elif ended:
            closed += 1
        else:
            timeout += 1
    for s in socks:
        s.close()
    print("answered=%d closed=%d refused=%d timeout=%d" % (answered, closed, refused, timeout))
    return 0


def pace(path, n, secs, line):
    start = time.monotonic()
    connected = refused = 0
    for i in range(n):
        delay = start + i * secs / n - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            s = connect(path, 2.0)
        except OSError:
            refused += 1
            continue
        connected += 1
        send(s, line)
        s.close()
    print("connected=%d refused=%d elapsed=%.1f" % (connected, refused, time.monotonic() - start))
    return 0


def main(argv):
    if len(argv) >= 3 and argv[0] == "ask":
        return ask(argv[1], argv[2], float(argv[3]) if len(argv) > 3 else 15.0)
    if len(argv) == 3 and argv[0] == "hold":
        return hold(argv[1], float(argv[2]))
    if len(argv) == 4 and argv[0] == "burst":
        return burst(argv[1], int(argv[2]), argv[3])
    if len(argv) == 5 and argv[0] == "pace":
        return pace(argv[1], int(argv[2]), float(argv[3]), argv[4])
    sys.stderr.write(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
