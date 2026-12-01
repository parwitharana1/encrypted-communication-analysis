from datetime import datetime
from zoneinfo import ZoneInfo
from geoip2.database import Reader
from geoip2.errors import AddressNotFoundError
from ipaddress import ip_address
import json
from main import process_events

# Track entire TLS session
def analyze_session(
        event,
        *,
        server_ip,
        business_tz,
        expected_countries,
        transfer_limit,
        client_country=None,
        cert_expires_at=None
):
    if event.get("id_resp_h") != server_ip:
        return []

    alerts = []
    started_at = event["ts"]
    local_start = datetime.fromtimestamp(started_at, tz=business_tz)

    if cert_expires_at is not None and started_at > cert_expires_at:
        alerts.append("Expired server certificate")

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
            alerts.append(f"Large session transfer ({direction}): {volume / 1024**2:.1f} MiB")

    return alerts

def lookup_country(reader, ip):
    if not ip or not ip_address(ip).is_global:
        return None

    try:
        return reader.country(ip).country.iso_code
    except AddressNotFoundError:
        return None

def read_json_log(path):
    with open(path, encoding="utf-8") as log:
        for line in log:
            if line.strip():
                yield json.loads(line)

def replay_logs(conn_path, ssl_path, *, geo_db=None, server_ip=None, expected_countries=()):
    tls_by_uid = (
        {record["uid"]: record for record in read_json_log(ssl_path)}
        if ssl_path else {}
    )

    for event in sorted(read_json_log(conn_path), key=lambda record: record["ts"]):
        uid = event.get("uid")
        event["tls"] = tls_by_uid.get(event.get("uid"))
    
    if geo_db is not None and event.get("id.resp_h") == server_ip:
        client_ip = event.get("id.orig_h")
        country = lookup_country(geo_db, client_ip)
        if country and country not in expected_countries:
            print(f"[ALERT] Unexpected client country {country}"
                  f"for {client_ip} -> {server_ip} (uid={uid})")
            
        process_events(event, now=event["ts"])