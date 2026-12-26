"""Three processes: "claude" starts "sh", which starts "git". Prints the last one's number."""
import os, time

for name in ("claude", "sh", "git"):
    open("/proc/self/comm", "w").write(name)
    if name != "git" and os.fork():
        os.wait()
        os._exit(0)
print(os.getpid(), flush=True)
time.sleep(60)
