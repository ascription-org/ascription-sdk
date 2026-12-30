#!/usr/bin/env python3
"""Checks the form of guide/GUIDE.md (rule T14). Standard library only.

  python3 -I suite/guide_check.py [--selftest]

It does not run the guide's code: each SDK's own test does that. It checks that the two languages have the same
blocks, in the listed order, that none is left unfilled, and that the guide has no code block outside them.
Exit status 0 only if nothing is wrong.
"""
import pathlib, re, sys

GUIDE = pathlib.Path(__file__).resolve().parent.parent / "guide" / "GUIDE.md"
LANGUAGES = ("ts", "python")
UNFILLED = "TO BE FILLED"
REQUIRED = ("DRAFT. Not reviewed by any outside cryptographer. Not for production use.", "Names and rules may change",
            "may stop verifying", "Never use")
FENCE = re.compile(r"^```(.*)$")


def problems(text):
    out = []
    listed = re.search(r"<!-- guide-snippets: ([a-z0-9 -]+) -->", text)
    if listed is None:
        return ["no list of snippet ids (<!-- guide-snippets: ... -->)"]
    ids = listed.group(1).split()
    if len(set(ids)) != len(ids):
        out.append("an id is listed twice")
    blocks = {language: [] for language in LANGUAGES}
    inside, tag, body = False, None, []
    for number, line in enumerate(text.splitlines(), 1):
        fence = FENCE.match(line)
        if fence is None:
            if inside:
                body.append(line)
            continue
        if inside:
            if fence.group(1).strip():
                out.append(f"line {number}: a code block opens inside another")
            if tag is not None:
                blocks[tag[0]].append((tag[1], "\n".join(body)))
            inside, tag, body = False, None, []
            continue
        inside = True
        tagged = re.fullmatch(r"(ts|python) guide:([a-z0-9-]+)", fence.group(1).strip())
        if tagged is None:
            out.append(f"line {number}: a code block without a language and a guide id: {fence.group(1).strip() or '(none)'!r}")
        else:
            tag = (tagged.group(1), tagged.group(2))
    if inside:
        out.append("the last code block is not closed")
    for language in LANGUAGES:
        got = [name for name, _ in blocks[language]]
        if got != ids:
            out.append(f"{language}: blocks {got}, the list says {ids}")
        for name, code in blocks[language]:
            if UNFILLED in code:
                out.append(f"{language} {name}: not filled in yet")
            elif not code.strip():
                out.append(f"{language} {name}: empty")
    for phrase in REQUIRED:
        if phrase not in text:
            out.append(f"the guide no longer says: {phrase!r}")
    return out


def selftest():
    head = "<!-- guide-snippets: a b -->\nDRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change. A bundle may stop verifying. Never use.\n"
    block = lambda language, name, code="x = 1": f"```{language} guide:{name}\n{code}\n```\n"
    good = head + block("ts", "a") + block("python", "a") + block("ts", "b") + block("python", "b")
    cases = {
        "a complete guide passes": (good, True),
        "a block left unfilled fails": (good.replace("x = 1", "# TO BE FILLED", 1), False),
        "a block missing in one language fails": (head + block("ts", "a") + block("python", "a") + block("ts", "b"), False),
        "blocks in another order fail": (head + block("ts", "b") + block("python", "a") + block("ts", "a") + block("python", "b"), False),
        "a code block without an id fails": (good + "```\nextra\n```\n", False),
        "an empty block fails": (good.replace("x = 1", "", 1), False),
        "a guide that drops a warning fails": (good.replace("Not for production use", "For production use"), False),
        "a guide without the list fails": (good.replace("<!-- guide-snippets: a b -->", ""), False),
    }
    ok = True
    for name, (text, want) in cases.items():
        got = not problems(text)
        print(("ok   " if got == want else "FAIL ") + name)
        ok = ok and got == want
    return ok


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(0 if selftest() else 1)
    found = problems(GUIDE.read_text(encoding="utf-8"))
    for line in found:
        print("FAIL " + line)
    print(f"{GUIDE.name}: {len(found)} problems")
    sys.exit(1 if found else 0)
