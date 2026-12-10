"""Counts the request heads in an exp47 pcap: Control's own (an Authorization header) and the
presigned ones (X-Amz-Signature in the query), by method and kind of object."""
import collections
import re
import subprocess
import sys

out = subprocess.run(["tcpdump", "-r", sys.argv[1], "-nn", "-A", "-s", "0"], check=True, capture_output=True, text=True, errors="replace").stdout
counts = collections.Counter()
packets = re.split(r"\n(?=\d\d:\d\d:\d\d\.\d+ IP )", out)
for p in packets:
    m = re.search(r"(GET|PUT|HEAD|POST|DELETE) (/\S*) HTTP/1\.1", p)
    if not m:
        continue
    method, path = m.groups()
    who = "presigned" if "X-Amz-Signature" in path else ("control" if re.search(r"(?i)authorization: AWS4", p) else "unknown")
    q = path.split("?", 1)
    kind = "list" if len(q) > 1 and "list-type" in q[1] else ("manifest" if "/manifests/" in q[0] else ("pack" if "/packs/" in q[0] else "other"))
    counts[(who, method, kind)] += 1
for k, v in sorted(counts.items()):
    print(*k, v)
