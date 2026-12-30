#!/usr/bin/env python3
"""A scripted normal pinentry for all tests. It records what it receives in FAKE_DIR."""
import os, signal, sys, time
here = os.environ["FAKE_DIR"]
def note(name, data):
    with open(os.path.join(here, name), "ab") as f: f.write(data)
def stopped(*_):
    note("stopped", b"x"); os._exit(0)
signal.signal(signal.SIGTERM, stopped)
def send(text):
    sys.stdout.buffer.write(text); sys.stdout.buffer.flush()
note("args", "\n".join(sys.argv[1:]).encode())
note("pid", str(os.getpid()).encode())
note("user_data", os.environ.get("PINENTRY_USER_DATA", "").encode())
send(b"OK ready\n")
while line := sys.stdin.buffer.readline():
    note("log", line)
    word = line.split()[0].upper() if line.split() else b""
    if word == b"" or word.startswith(b"#"): continue
    if word == b"GETPIN":
        pins = os.path.join(here, "pins")
        if os.path.exists(pins):  # one answer per line, used in order
            first, *rest = open(pins).read().splitlines()
            with open(pins, "w") as f: f.write("\n".join(rest))
            send(b"D " + first.encode() + b"\nOK\n")
        else:
            send(b"S STATUS kept\nD a%25b\nOK\n")
    elif word == b"CONFIRM":  # one answer per line, used in order
        with open(os.path.join(here, "confirms")) as f: first, *rest = f.read().split()
        with open(os.path.join(here, "confirms"), "w") as f: f.write(" ".join(rest))
        send({"ok": b"OK\n", "third": b"ERR 83886194 no\n", "cancel": b"ERR 83886179 no\n",
              "timeout": b"ERR 83886142 no\n"}[first])
    elif line.strip() == b"GETINFO flavor":
        send(b"D " + os.environ.get("FAKE_FLAVOR", "qt").encode() + b"\nOK\n")
    elif word == b"HANG":
        note("hanging", b"x")
        # Python misses a signal that comes just before a sleep starts, until that sleep ends.
        for _ in range(600): time.sleep(0.1)
    elif word == b"SETDESC" and b"Save " in line and "FAKE_REFUSES" in os.environ: send(b"ERR 1 no\n")
    elif word == b"DIE": os._exit(3)
    elif word == b"ASK":
        send(b"INQUIRE QUALITY x\n")
        while (reply := sys.stdin.buffer.readline()):
            note("log", reply)
            if reply.split()[0] in (b"END", b"CAN"): break
        send(b"S asked\nOK\n")
    elif word == b"BYE":
        send(b"OK closing\n# last words\n"); break
    elif word == b"BAD": send(b"ERR 1 no\n")
    else: send(b"OK\n")
