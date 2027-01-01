#!/usr/bin/python3
"""Checks that links between our guides work, and that DEVELOPMENT.md has the sections AGENTS.md names in bold."""
import os
import re
import subprocess
import sys

REPO = "https://github.com/mnalmahmud/pinentry-bio"


def headings(path):
    return re.findall(r"^#+ (.*)", open(path).read(), re.M)


def anchors(path):
    return [re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings(path)]


os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
broken, count = [], 0
for path in subprocess.check_output(["git", "ls-files", "*.md", "*.yml"], text=True).split():
    text = open(path).read().replace(f"{REPO}/blob/main/", "/").replace(f"{REPO}#", "/README.md#")
    for link in re.findall(r"\]\((?!http)([^)\s]+)\)", text):
        count += 1
        file, _, anchor = link.partition("#")
        target = file[1:] if file.startswith("/") else os.path.join(os.path.dirname(path), file) if file else path
        if not os.path.exists(target) or anchor and anchor not in anchors(target):
            broken.append(f"{path}: {link}")
names = re.findall(r"\*\*(.+?)\*\*", open("AGENTS.md").read())
known = headings("DEVELOPMENT.md")
broken += [f"AGENTS.md: DEVELOPMENT.md has no section {name}" for name in names if name not in known]
if broken or not count or not names:
    sys.exit("\n".join(["Broken links:", *broken]))
