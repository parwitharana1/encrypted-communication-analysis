from datetime import datetime
from ipaddress import ip_address
import json

# Track entire TLS session
def analyze_session(
        event,
        *,
        server_ip,
        business_tz,
        expected_countries,
        transfer_limit,
        client_country=None,
):
    if event.get("id.resp_h") != server_ip:
        return []

    alerts = []
    started_at = event["ts"]
    local_start = datetime.fromtimestamp(started_at, tz=business_tz)

    if client_country is not None and client_country not in expected_countries:
        alerts.append(f"Unexpected client country: {client_country}")

    if local_start.weekday() >= 5 or not 7 <= local_start.hour < 19:
        alerts.append(f"Off-hours connection at {local_start.isoformat()}")

    for field, direction in (
        ("orig_bytes", "client to server"),
        ("resp_bytes", "server to client")
    ):
        volume = event.get(field)
        if volume is not None and volume >= transfer_limit:
            alerts.append(f"Large session transfer ({direction}): {volume / 1024**3:.1f} GiB")

    return alerts

# Checks origin of IP address
def lookup_country(reader, ip):
    if not ip or not ip_address(ip).is_global:
        return None

    from geoip2.errors import AddressNotFoundError
    try:
        return reader.country(ip).country.iso_code
    except AddressNotFoundError:
        return None

def read_json_log(path):
    with open(path, encoding="utf-8") as log:
        for line in log:
            if line.strip():
                yield json.loads(line)

# Replays entire log session just in case the session connection exceeds the 5 minute window
def replay_logs(
        conn_path, 
        ssl_path=None,
        http_path=None, 
        *, 
        process_event,
        geo_db=None, 
        server_ip=None,
        business_tz=None,
        transfer_limit=100*1024**2,
        expected_countries=()
    ):

    tls_by_uid = (
        {record["uid"]: record for record in read_json_log(ssl_path)}
        if ssl_path else {}
    )

    records = []
    for kind, path in (("conn", conn_path), ("http", http_path)):
        if path:
            records.extend((kind, event) for event in read_json_log(path))
        records.sort(key=lambda item: float(item[1]["ts"]))

        for kind, event in records:
            if kind == "conn":
                uid = event.get("uid")
                event["tls"] = tls_by_uid.get(uid)

                if server_ip and event.get("id.resp_h") == server_ip:
                    client_ip = event.get("id.orig_h")
                    country = (
                        lookup_country(geo_db, client_ip)
                        if geo_db is not None else None
                    )
                    
                    alerts = analyze_session(
                        event,
                        server_ip=server_ip,
                        business_tz=business_tz,
                        expected_countries=expected_countries,
                        transfer_limit=transfer_limit,
                        client_country=country
                        )
                    for alert in alerts:
                        print(f"[ALERT] {alert} (source={client_ip}, uid={uid})")
            
        process_event(event, now=event["ts"])