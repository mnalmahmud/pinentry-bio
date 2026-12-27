"""Four processes: "claude" starts "sh", which starts "git" in /usr/share, which starts "gpg".
Prints the last one's number."""
import os, time

for name in ("claude", "sh", "git", "gpg"):
    open("/proc/self/comm", "w").write(name)
    if name == "sh":
        os.chdir("/usr/share")
    if name != "gpg" and os.fork():
        os.wait()
        os._exit(0)
print(os.getpid(), flush=True)
time.sleep(60)
