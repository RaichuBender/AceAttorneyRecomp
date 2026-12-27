#!/usr/bin/env python3
"""Apply names recovered from tables in ARM9 to a dsd symbols.txt.

  name_symbols.py extract/rom/arm9/arm9.bin config/usa/arm9/symbols.txt

Only renames dsd's automatic names, so manual names are never overwritten.
Evidence for each table is in docs/findings.md.
"""
import re, struct, sys
from pathlib import Path

BASE = 0x02000000
SCRIPT_TABLE, PROCESS_TABLE = 0x020B3F98, 0x020B3B2C
PROCESSES = """CapcomLogoProcess TitleScreenProcess GameOverScreenProcess CourtProcess
InvestigationProcess TestimonyProcess QuestioningProcess CourtRecordProcess EvidenceAddedProcess
VerdictProcess SaveGameProcess EpisodeClearedProcess SelectEpisodeProcess ContinueSaveProcess
ClearSaveProcess""".split()

arm9, path = Path(sys.argv[1]).read_bytes(), Path(sys.argv[2])
table = lambda at, n: struct.unpack_from(f"<{n}I", arm9, at - BASE)
names = {SCRIPT_TABLE: "gScriptCmdFuncs", PROCESS_TABLE: "gGameProcesses"}
for i, a in enumerate(table(SCRIPT_TABLE, 128)): names.setdefault(a, f"Command{i:02X}")
names.update(zip(table(PROCESS_TABLE, 15), PROCESSES))
names[table(SCRIPT_TABLE, 128)[0x60]] = "CommandNop"

done, lines = set(), []
for line in path.read_text().splitlines():
    m = re.match(r"(\S+)( .*addr:0x([0-9a-f]+).*)", line)
    a = int(m[3], 16) if m else None
    if a in names:
        if re.match(r"(func|data)_", m[1]): line = names[a] + m[2]
        done.add(a)
    lines.append(line)
path.write_text("\n".join(lines) + "\n")
missing = {hex(a): n for a, n in names.items() if a not in done}
print(f"{len(done)}/{len(names)} addresses found; missing: {missing or 'none'}")
sys.exit(bool(missing))
