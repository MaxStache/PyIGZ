from pyigz import read_iga, IGZ
from pyigz.igz import IGZMemory, IGZObject
import filecmp
from pathlib import Path


title_archive = read_iga("Title.bld")

title_level_igz = IGZ.load(title_archive.fileByName("level.bld"))
title_level_igz.saveToFile("myIGZ.bld")


Path("original.bld").write_bytes(title_archive.fileByName("level.bld"))
cm = filecmp.cmp(
    "original.bld",
    "myIGZ.bld"
)
print(cm)

orig = Path("original.bld").read_bytes()
mine = Path("myIGZ.bld").read_bytes()
common_len = min(len(orig), len(mine))
same = sum(a == b for a, b in zip(orig, mine))
match_pct = same / max(len(orig), len(mine), 1) * 100

prefix_len = next((i for i in range(common_len) if orig[i] != mine[i]), common_len)

print(f"sizes: original={len(orig)} mine={len(mine)}")
print(f"match: {same}/{max(len(orig), len(mine))} bytes ({match_pct:.2f}%)")
print(f"matching prefix: {prefix_len} bytes (first diff at 0x{prefix_len:X})")


assert title_level_igz.root != None

data: IGZMemory = title_level_igz.root._data

first_rhs_stack = None
for obj in title_level_igz.objects.values():
    if obj.typeName == "RHSValueStack":
        #print(obj._value)
        pass

def dump_ops(ops, start, end, depth, lines):
    i = start
    while i < end:
        op: IGZObject = ops[i]
        lines.append("    " * depth + repr(op))

        n = op._branchPC  # all descendants, including nested ones
        child_end = min(i + 1 + n, end)  # guard against bad counts

        if op.typeName == "OpSetValue":
            lines.append("    " * depth + "      --> " + repr(op._LHS))
            lines.append("    " * depth + "      --> " + repr(op._RHS))

        if n > 0:
            dump_ops(ops, i + 1, child_end, depth + 1, lines)

        i = child_end


lines = []

for itm in data.items:
    if not isinstance(itm, IGZObject):
        continue

    # Root objects here

    if itm.typeName == "tfbScriptInfo":
        lines.append(f"=== tfbScriptInfo #{len(lines)} ===")
        dump_ops(itm._opList, 0, len(itm._opList), 0, lines)
        lines.append("")

with open("myscript.txt", "w") as f:
    f.write("\n".join(lines))