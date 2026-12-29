"""What each shipped binary's link map says was linked from outside target/."""
import collections, pathlib, re, sys

NAME = re.compile(r"^(callgate(?:[-_](?:worker|schema[-_]worker|typecheck))?)-[0-9a-f]{16}$")
MEMBER = re.compile(r"^(.*\.(?:a|rlib|lib|tbd))(?:\[\d+\])?\((.*)\)$")


def live(text):
    """(file, bytes, symbol or None) of each part that is in the output."""
    if "# Object files:" in text:  # Apple's ld
        files, part = {}, None
        for line in text.splitlines():
            if line.startswith("# "):
                part = line
            elif part == "# Object files:":
                m = re.match(r"\[\s*(\d+)\] (.*)$", line)
                files[m[1]] = m[2]
            elif part and (part.startswith("# Symbols") or part.startswith("# Address")):
                m = re.match(r"0x([0-9A-Fa-f]+)\s+0x([0-9A-Fa-f]+)\s+\[\s*(\d+)\] (.*)$", line)
                if m:
                    yield files[m[3]], int(m[2], 16), m[4]
        return
    if "Linker script and memory map" in text:  # GNU ld
        text = text.split("Linker script and memory map", 1)[1]
        for m in re.finditer(r"0x0*([0-9a-f]+)[ \t]+0x([0-9a-f]+)[ \t]+(/?\S.*)$", text, re.M):
            if m[1] and int(m[1], 16) and int(m[2], 16):
                yield m[3], int(m[2], 16), None
        return
    for line in text.splitlines():  # lld
        m = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+\d+ (\s*)(.*)$", line)
        if not m or not int(m[1], 16):
            continue
        if ":(" in m[4]:
            last = m[4].rsplit(":(", 1)[0]
            yield last, int(m[2], 16), None
        elif len(m[3]) >= 14 and m[4]:
            yield last, 0, m[4]


bad = 0
seen = set()
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.map")):
    m = NAME.match(path.stem)
    if not m:
        continue
    text = path.read_text(errors="replace")
    kind = "apple" if "# Object files:" in text else "gnu" if "Linker script and memory map" in text else "lld"
    sizes, members, symbols = collections.Counter(), collections.defaultdict(collections.Counter), set()
    for file, size, symbol in live(text):
        file = file.strip()
        if file.startswith("<") or "/target/" in file or file.startswith("target/") or "/rustc" in file.split("/lib")[0] and file.endswith("symbols.o"):
            continue
        found = MEMBER.match(file)
        archive, member = (found[1], found[2]) if found else (file, "")
        sizes[archive] += size
        members[archive][member] += size
        if "compiler_builtins" in archive and symbol:
            symbols.add(symbol)
    seen.add(m[1])
    print(f"MAP == {path.stem} ({kind})")
    if not sizes:
        bad = 1
        print("MAP nothing read: the parser or the map is wrong")
    for archive, size in sorted(sizes.items()):
        rust = [n for n in members[archive] if ".rcgu." in n or n.endswith(".rmeta")]
        other = sorted(n for n in members[archive] if n and n not in rust)
        print(f"MAP {archive} | {size} bytes | {len(rust)} rust objects | {len(other)} others: {' '.join(other)}")
    maths = sorted({s for s in symbols if "math" in s or "libm" in s})
    print(f"MAP compiler_builtins math symbols ({len(maths)}): {' '.join(maths)}")
print("MAP binaries:", " ".join(sorted(seen)))
sys.exit(bad or len({n.replace('_', '-') for n in seen}) != 4)
