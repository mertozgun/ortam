"""Pre-copy of exp33 again, with each simulated save half a window away from the product's saves:
today's save syncs and pauses the VM at its capture, so a copy that begins there starts while the
guest writes nothing. Here a save is simulated 150 s after each capture of the work, over the 300 s
before it, so that no product pause or sync lies at its start. Writes <run>/precopy_mid.json.

  python3 spike/exp33_precopy_mid.py <exp33 out dir> <exp33_blocks binary> <scratch dir>
"""

import json
import subprocess
import sys
from pathlib import Path

out, blocks, scratch = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
HALF = 150 * 10**9
for run in sorted(out.iterdir()):
    packed = run / "trace.bin.zst"
    if not packed.exists():
        continue
    result = json.loads((run / "result.json").read_text())
    over = next((e["ns"] for e in result["events"] if e["what"] == "work over"), None)
    ticks = [json.loads(line) for line in (run / "ticks.jsonl").read_text().splitlines() if line.strip()]
    ats = [t["at_ns"] + HALF for t in ticks if t.get("dropped") == 0 and over and t["at_ns"] + HALF <= over]
    if not ats:
        continue
    trace = scratch / "trace.bin"
    subprocess.run(["zstd", "-q", "-d", "-f", str(packed), "-o", str(trace)], check=True)
    windows = [f"{at - 2 * HALF}:{at}" for at in ats]
    found = [json.loads(subprocess.run([blocks, "precopy", str(trace), str(over), str(rate), "15", *windows], capture_output=True, text=True, check=True).stdout)
             for rate in (500, 1000, 2000)]
    (run / "precopy_mid.json").write_text(json.dumps(found) + "\n")
    trace.unlink()
    print(run.name, len(ats), flush=True)
