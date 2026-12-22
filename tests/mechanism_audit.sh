#!/bin/sh
# every failure a child can report must be in static_mechanism()'s table (src/linux/spawn.cpp),
# or the parent can only say "child setup"; and it must fit the report's buffer.
#
# usage: mechanism_audit.sh <source dir>
set -e
python3 - "$1" <<'PY'
import re, sys
root = sys.argv[1]
apply = open(root + "/src/linux/apply.cpp").read()
spawn = open(root + "/src/linux/spawn.cpp").read()
start = spawn.index("kNames[] = {")
table = set(re.findall(r'"([^"]+)"', spawn[start:spawn.index("};", start)]))
size = int(re.search(r"char mech\[(\d+)\]", spawn).group(1))
used = set(re.findall(r'\bdie\(\s*Errc::\w+,\s*"([^"]+)"', apply)) | set(re.findall(r'"(redirect: [^"]+)"', apply))
used |= set(re.findall(r'\.mech\[k\] = "([^"]+)"', spawn))
bad = [f"not in the table: {m}" for m in sorted(used - table)]
bad += [f"longer than the report's {size - 1} bytes: {m}" for m in sorted(used) if len(m) >= size]
for b in bad: print("FAIL mechanism_audit:", b)
if not used: bad = ["nothing found: the pattern is stale"]; print("FAIL mechanism_audit:", bad[0])
if not bad: print(f"ok mechanism_audit ({len(used)} names)")
sys.exit(1 if bad else 0)
PY
