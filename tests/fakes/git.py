"""Four processes: "claude" starts "sh", which starts "git commit" in /usr/share or $WORK,
which starts "gpg". Prints the last one's number."""
import os, sys, time

is_git = sys.argv[1:] == ["commit"]
for name in ("git", "gpg") if is_git else ("claude", "sh", "git"):
    if name == "git" and not is_git:  # again, now with git's command line
        code = open("/proc/self/cmdline").read().split("\0")[2]
        os.execv(sys.executable, ["git", "-c", code, "commit"])
    open("/proc/self/comm", "w").write(name)
    if name == "sh":
        os.chdir(os.environ.get("WORK", "/usr/share"))
    if name != "gpg" and os.fork():
        os.wait()
        os._exit(0)
print(os.getpid(), flush=True)
time.sleep(60)
