import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

root = Path(__file__).resolve().parent
provenance = json.loads((root / "PROVENANCE.json").read_text())
archive = root / provenance["archive"]
assert hashlib.sha256(archive.read_bytes()).hexdigest() == provenance["sha256"]
actual_files = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
assert actual_files == set(provenance["upstream_files"]) | set(provenance["added_files"])
with tempfile.TemporaryDirectory() as temporary:
    original = Path(temporary)
    extracted = set()
    with tarfile.open(archive) as packed:
        for member in packed.getmembers():
            if member.isdir():
                continue
            assert member.isfile()
            relative = Path(member.name).relative_to(f"russh-{provenance['version']}")
            assert not relative.is_absolute() and ".." not in relative.parts
            target = original / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(packed.extractfile(member).read())
            extracted.add(str(relative))
    assert extracted == set(provenance["upstream_files"])
    changed = []
    for name in provenance["patches"]:
        patch = (root / name).read_text()
        changed += [line.removeprefix("+++ b/") for line in patch.splitlines() if line.startswith("+++ b/")]
        subprocess.run(
            ["patch", "--batch", "--forward", "-p1", "-i", str(root / name)],
            cwd=original,
            check=True,
            capture_output=True,
        )
    modified = provenance["modified_files"]
    assert len(set(modified)) == len(modified) and set(changed) == set(modified)
    for relative in extracted:
        assert (original / relative).read_bytes() == (root / relative).read_bytes(), relative
print(
    f"verified russh {provenance['version']}: {len(extracted)} upstream files, "
    f"{len(provenance['patches'])} patches over {len(modified)} files"
)
