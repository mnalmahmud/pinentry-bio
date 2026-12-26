"""Prints the licence texts of all dependencies. Give it the output of cargo metadata."""
import json, sys
from pathlib import Path

for package in json.load(sys.stdin)["packages"]:
    if package["source"]:  # not our own
        print(f"{'=' * 80}\n{package['name']} {package['version']}: {package['license'] or 'see below'}\n{package['repository'] or ''}\n")
        folder = Path(package["manifest_path"]).parent
        for file in sorted(folder.iterdir()):
            if file.is_file() and file.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")):
                print(file.read_text(errors="replace"))
