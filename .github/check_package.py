#!/usr/bin/env python3
"""Checks the packed npm package before it is staged. Neutral things only: version, file list, size, file kinds,
install scripts, private-key material. Standard library only.

  python3 -I check_package.py <output of `npm pack --json`> <wanted version>      run in typescript/
"""
import json, pathlib, re, sys, tarfile

LIMIT = 200_000  # bytes, packed
ALLOWED_TOP = {"package.json", "LICENSE", "README.md", "COPIED.md"}
SCRIPTS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack", "preuninstall", "postuninstall"}
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|_authToken|\"(d|priv)\"\s*:\s*\"[A-Za-z0-9_-]{20,}\"")

def main(pack_json, wanted):
    pack = json.loads(pathlib.Path(pack_json).read_text(encoding="utf-8"))[0]
    package = json.loads(pathlib.Path("package.json").read_text(encoding="utf-8"))
    bad = []
    if not (pack["version"] == package["version"] == wanted):
        bad.append(f"version: asked {wanted!r}, package.json {package['version']!r}, packed {pack['version']!r}")
    if pack["name"] != "@ascription/sdk" or package.get("private"):
        bad.append("name or private")
    if "-" not in wanted:
        bad.append("not a pre-release version: this workflow stages drafts under the tag `draft` only")
    if SCRIPTS & set(package.get("scripts", {})):
        bad.append("an install or publish script: " + ", ".join(sorted(SCRIPTS & set(package["scripts"]))))
    lock = json.loads(pathlib.Path("package-lock.json").read_text(encoding="utf-8"))
    bad += [f"a dependency with an install script: {k}" for k, v in lock.get("packages", {}).items() if v.get("hasInstallScript")]
    if pack["size"] > LIMIT:
        bad.append(f"packed size {pack['size']} is over {LIMIT}")
    for f in pack["files"]:
        p = f["path"]
        if not (p in ALLOWED_TOP or (p.startswith("dist/") and p.endswith((".js", ".d.ts")) and "/" not in p[5:])):
            bad.append("a file that does not belong in the package: " + p)
    packed = {f["path"] for f in pack["files"]}
    if not ALLOWED_TOP <= packed:
        bad.append("a required file is missing")
    # A pack made without the build holds no code: every entry point must be in the file, with its types.
    for entry, target in package.get("exports", {}).items():
        for wanted in (target.removeprefix("./"), target.removeprefix("./").removesuffix(".js") + ".d.ts"):
            if wanted not in packed:
                bad.append(f"the entry point {entry} names {wanted}, which is not in the package")
    with tarfile.open(pack["filename"]) as tar:
        for m in tar.getmembers():
            if not m.isfile():
                bad.append("not a plain file: " + m.name)
                continue
            data = tar.extractfile(m).read()
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                bad.append("not text: " + m.name)
            if SECRET.search(data):
                bad.append("looks like private key material: " + m.name)
    for line in bad:
        print("FAIL " + line)
    print(f"{pack['name']}@{pack['version']} {pack['filename']} files {len(pack['files'])} packed {pack['size']} integrity {pack['integrity']}")
    return 1 if bad else 0

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
