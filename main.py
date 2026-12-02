import sys
import json
import time
from collections import defaultdict, deque
import argparse
from geoip2.database import Reader
from zoneinfo import ZoneInfo
from detect_threats import analyze_additional_threats, numeric
from connection_checks import replay_logs


WINDOW = 300 # 5 minute rolling window

connections = defaultdict(deque)
active_alerts = defaultdict(set)

def analyze_ip(events):
    detections = {}

    # Detect port scans against same target
    failed_ports = defaultdict(set)

    for event in events:
        proto = event.get("proto")
        if proto in ("tcp", "udp") and event.get("conn_state") in ("S0", "REJ"):
            target = event.get("id.resp_h")
            port = event.get("id.resp_p")

            if target is not None and port is not None:
                failed_ports[(proto, target)].add(port)

    max_ports = max(
        (len(ports) for ports in failed_ports.values()), default = 0)
    if max_ports >= 15:
        detections["port_scan"] = (25, f"possible port scan: {max_ports} ports")

    hosts = {
        e.get("id.resp_h")
        for e in events
        if e.get("id.resp_h")
    }

    if len(hosts) >= 20:
        detections["host_scan"] = (29, f"contacted {len(hosts)} distinct hosts")

    uploaded = sum(
    numeric(event.get("orig_bytes"))
    for event in events
    )

    if uploaded >= 100 * 1024 * 1024:
        detections["large_upload"] = (15, f"outbound volume: {uploaded / 1048576:.1f} MiB")
    # additional detection rules from detect_threats.py  
    detections.update(analyze_additional_threats(events))

    tls_failure = defaultdict(int)
    for event in events:
        tls = event.get("tls")
        target = event.get("id.resp_h")

        if tls is not None and tls.get("established") is False and target:
            tls_failure[target] += 1

    for target, count in tls_failure.items():
        if count >= 10:
            detections[f"tls_handshake_failures:{target}"] = (
                10,
                f"{count} unsuccessful TLS handshakes to {target}"
            )

    return detections

def process_events(event, now=None):
    ip = event.get("id.orig_h")

    if not ip:
        return

    if now is None:
        timestamp = event.get("ts")
        now = float(timestamp) if timestamp is not None else time.time()

    recent = connections[ip]

    recent.append((now, event))

    # remove events older than 5 minutes
    while recent and recent[0][0] < now - WINDOW:
        recent.popleft()

    # Strip timestamps before analysis
    events = [e for timestamp, e in recent]

    detections = analyze_ip(events)
    current = set(detections)
    previous = active_alerts[ip]

    new_alerts = current - previous

    if now is None:
        now = time.time()

    if new_alerts:
        score = min(100, sum(weight for weight, _ in detections.values()))

        print(f"\n[ALERT] Source: {ip}")
        print(f"Risk score: {score}/100")

        for rule in sorted(new_alerts):
            print(f" - {detections[rule][1]}")
        print(flush=True)

    active_alerts[ip] = current

    # Restore timestamps for rolling window
    connections[ip] = recent




def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--conn-log")
    parser.add_argument("--ssl-log")
    parser.add_argument("--geo-db")
    parser.add_argument("--server-ip")
    parser.add_argument("--expected-countries", nargs="+", default=[])
    parser.add_argument("--business-tz", default="UTC")
    parser.add_argument("--transfer-limit-gib", type=int, default=100)
    args = parser.parse_args()

    if args.geo_db:
        if not (args.conn_log and args.server_ip and args.expected_countries):
            parser.error("--geo-db requires --conn-log, --server-ip, and --expected-countries")

        with Reader(args.geo_db) as geo_db:
            replay_logs(
                args.conn_log, 
                args.ssl_log, 
                process_event=process_events,
                server_ip=args.server_ip,
                business_tz=ZoneInfo(args.business_tz),
                transfer_limit=args.transfer_limit_gib * 1024**3,
                expected_countries={code.upper() for code in args.expected_countries},
            )

    elif args.conn_log:
        replay_logs(
            args.conn_log, 
            args.ssl_log, 
            process_event=process_events,
            server_ip=args.server_ip,
            business_tz=ZoneInfo(args.business_tz),
            transfer_limit=args.transfer_limit_gib * 1024**3)
    else:
        for line in sys.stdin:
                if line.strip():
                    try:
                        event = json.loads(line)
                        process_events(event)
                    except(json.JSONDecodeError, ValueError, TypeError) as e:
                        print(f"Error: {e}", flush=True)
                        continue

    

if __name__ == "__main__":
    main()