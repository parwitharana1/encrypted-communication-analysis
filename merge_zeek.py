import json
import sys

from pathlib import Path

root = Path(
    sys.argv[1] if len(sys.argv) > 1 else "."
)

rows = []

# Collect information from different Zeek logs
for name in (
    "conn.log",
    "ssl.log",
    "http.log",
    "dns.log"
):

    path = root / name

    if path.exists():

        with path.open() as f:

            rows.extend(
                json.loads(line)
                for line in f
                if line.strip()
            )

# Organize events by timestamp
rows.sort(
    key=lambda e: float(e["ts"])
)

# Send events to the monitoring program
for row in rows:

    print(json.dumps(row))