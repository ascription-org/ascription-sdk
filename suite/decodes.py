#!/usr/bin/env python3
"""Writes suite/ed25519-decodes.json: the 32-byte strings on which both SDKs answer one question (rules K8, T15).

  python3 suite/decodes.py            write the file
  python3 suite/decodes.py --check    fail if the file on disk is not what this script writes

The question is in the file. This script holds no answer to it and no curve arithmetic: it writes whole numbers as
bytes and takes SHA-256. The answers come from the two SDKs and must be equal, line by line.
SYNTHETIC test data. Standard library only.
"""
import hashlib, json, pathlib, sys

HERE = pathlib.Path(__file__).resolve().parent
P = 2**255 - 19
PREFIX = "SYNTHETIC ed25519 decode case "
COUNT = 100000


def encode(y, sign):
    return (y | (sign << 255)).to_bytes(32, "little")


def name(y):
    if y >= P:
        return "p" if y == P else f"p + {y - P}"
    return {0: "0", 1: "1", 2: "2", P - 1: "p - 1", P - 2: "p - 2", (P - 1) // 2: "(p - 1) / 2"}[y]


def random_line(i):
    return hashlib.sha256((PREFIX + str(i)).encode("utf-8")).digest()


def build():
    ys = sorted(set(range(P, 2**255)) | {0, 1, 2, P - 1, P - 2, (P - 1) // 2})
    edge = [{"hex": encode(y, s).hex(), "about": f"y = {name(y)}, sign bit {s}"} for y in ys for s in (0, 1)]
    small = json.loads((HERE / "ed25519-small-order.json").read_text(encoding="utf-8"))["canonical"]
    edge += [{"hex": c["hex"], "about": f"a point of order {c['order']} (suite/ed25519-small-order.json)"} for c in small]
    h = hashlib.sha256()
    for e in edge:
        h.update(bytes.fromhex(e["hex"]))
    for i in range(COUNT):
        h.update(random_line(i))
    return {
        "note": "SYNTHETIC test data, written by suite/decodes.py. Inputs only: this file holds no answers.",
        "question": "Does this 32-byte string decode as an Ed25519 public key by RFC 8032 section 5.1.3? It does not "
                    "if y is not below p, if no x exists for y, or if x is 0 and the sign bit is set. This is the "
                    "decoding alone, not whether the SDK accepts the key: a point of small order decodes, and rule "
                    "K5 refuses it all the same.",
        "lines": "First the strings of `edge`, in order. Then `random.count` strings: string i, from 0, is the "
                 "SHA-256 of the UTF-8 bytes of `random.prefix` followed by i in decimal.",
        "report": "Under `decodes` in the results file: one string with one character per line, in order: `1` if "
                  "the line decodes, `0` if it does not.",
        "edge": edge,
        "random": {"prefix": PREFIX, "count": COUNT},
        "total": len(edge) + COUNT,
        "sha256_of_all_lines": h.hexdigest(),
    }


if __name__ == "__main__":
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    path = HERE / "ed25519-decodes.json"
    if sys.argv[1:] == ["--check"]:
        if path.read_text(encoding="utf-8") != text:
            sys.exit("ed25519-decodes.json is not what suite/decodes.py writes")
        print("ed25519-decodes.json: reproduced")
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.name}: {len(build()['edge'])} edge lines, {COUNT} random")
