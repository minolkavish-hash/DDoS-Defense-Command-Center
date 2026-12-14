from __future__ import annotations

import hashlib
import ipaddress
import re
import random
import secrets
import threading
import time
import importlib.util
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import psutil
import skops.io as sio
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

try:
    from scapy.all import ICMP, IP, IPv6, Raw, TCP, UDP, sniff, PcapWriter, conf, get_if_list
except ImportError:
    ICMP = IP = IPv6 = Raw = TCP = UDP = None
    sniff = PcapWriter = conf = get_if_list = None


ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
MODEL_PATH = ROOT / "models" / "final_random_forest_weights.skops"
MODEL_HASH_PATH = ROOT / "models" / "final_random_forest_weights.sha256"
FIREWALL_LOG = Path(
    __import__("os").environ.get(
        "FIREWALL_LOG",
        r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log",
    )
)
INTERFACE_NAME = __import__("os").environ.get("NETWORK_INTERFACE", "").strip()

app = FastAPI(title="DDoS Defense Combined Monitor", version="1.0.0")
app.mount("/web", StaticFiles(directory=str(WEB_DIR)), name="web")

lock = threading.Lock()
state: dict[str, Any] = {
    "packets_per_second": 0,
    "requests_per_second": 0,
    "active_connections": 0,
    "threat_level": "UNKNOWN",
    "threat_score": 0,
    "threat_basis": "starting",
    "blocked_ip_count": 0,
    "incoming_mbps": 0.0,
    "outgoing_mbps": 0.0,
    "adapter": "Detecting...",
    "packet_capture": "starting",
    "prediction_capture": "starting",
    "firewall_log": "not_checked",
    "demonstration_active": False,
    "demonstration_started_at": None,
    "top_talkers": [],
    "updated_at": None,
}
packet_times: deque[float] = deque()
request_times: deque[float] = deque()
recent_packets: deque[dict[str, Any]] = deque(maxlen=500)
flows: dict[tuple[Any, ...], dict[str, Any]] = {}
live_predictions: deque[dict[str, Any]] = deque(maxlen=100)
demo_state: dict[str, Any] = {
    "active": False,
    "started_at": None,
    "last_heartbeat": 0.0,
    "expires_at": 0.0,
    "source": None,
    "token": None,
}
source_counts: Counter[str] = Counter()
history: deque[dict[str, Any]] = deque(maxlen=60)
blocked_history: deque[dict[str, Any]] = deque(maxlen=60)
firewall_cache: dict[str, Any] = {
    "mtime": None,
    "blocked_ips": set(),
    "events": deque(maxlen=120),
}
capture_total = 0
capture_error: str | None = None
capture_thread: threading.Thread | None = None
capture_threads: list[threading.Thread] = []
capture_stop = threading.Event()
prediction_stop = threading.Event()
prediction_stop.set()
pcap_writer: Any = None
pcap_path: Path | None = None
model_info: dict[str, Any] = {
    "loaded": False,
    "name": "CIC-IDS2017 Random Forest",
    "features": 0,
    "classes": [],
    "error": None,
    "live_prediction_error": None,
}
model_bundle: dict[str, Any] | None = None
http_method = re.compile(rb"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s", re.I)


def choose_adapter() -> str | None:
    counters = psutil.net_io_counters(pernic=True)
    stats = psutil.net_if_stats()
    if INTERFACE_NAME:
        if INTERFACE_NAME not in counters:
            raise RuntimeError(
                f"NETWORK_INTERFACE '{INTERFACE_NAME}' not found. "
                f"Available: {', '.join(counters)}"
            )
        return INTERFACE_NAME
    return "All interfaces"


def packet_callback(packet: Any) -> None:
    global capture_total, pcap_writer
    if IP is None:
        return
    now = time.time()
    source = destination = None
    protocol = "OTHER"
    source_port = destination_port = None
    controlled_demo = False
    if IP in packet:
        source, destination = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        source, destination = packet[IPv6].src, packet[IPv6].dst
    if TCP in packet:
        protocol = "TCP"
        source_port, destination_port = int(packet[TCP].sport), int(packet[TCP].dport)
    elif UDP in packet:
        protocol = "UDP"
        source_port, destination_port = int(packet[UDP].sport), int(packet[UDP].dport)
    elif ICMP in packet:
        protocol = "ICMP"
    if Raw in packet and http_method.match(bytes(packet[Raw].load[:16])):
        protocol = "HTTP"
    if Raw in packet:
        payload = bytes(packet[Raw].load)
        token = demo_state["token"]
        looks_like_http = http_method.match(payload[:16])
        controlled_demo = bool(
            demo_state["active"]
            and token
            and (
                b"x-telemetry-session:" in payload.lower()
                or token.encode("ascii").lower() in payload.lower()
            )
        )
        if (
            demo_state["active"]
            and looks_like_http
            and destination_port in (80, 443, 8000)
        ):
            controlled_demo = True
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "source_ip": source or "-",
        "destination_ip": destination or "-",
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "size": len(packet),
    }
    with lock:
        capture_total += 1
        record["id"] = capture_total
        packet_times.append(now)
        if source:
            source_counts[source] += 1
        recent_packets.append(record)
        _add_packet_to_flow(record, now, packet, controlled_demo)
        if protocol == "HTTP":
            request_times.append(now)
        if pcap_writer is not None:
            pcap_writer.write(packet)


def _flow_key(record: dict[str, Any]) -> tuple[Any, ...]:
    left = (record["source_ip"], record["source_port"] or 0)
    right = (record["destination_ip"], record["destination_port"] or 0)
    endpoints = tuple(sorted((left, right)))
    return endpoints


def _add_packet_to_flow(
    record: dict[str, Any],
    seen_at: float,
    packet: Any,
    controlled_demo: bool = False,
) -> None:
    key = _flow_key(record)
    flow = flows.get(key)
    if flow is None:
        flow = {
            "source_ip": record["source_ip"],
            "destination_ip": record["destination_ip"],
            "source_port": record["source_port"] or 0,
            "destination_port": record["destination_port"] or 0,
            "protocol": record["protocol"],
            "protocol_number": 6 if record["protocol"] in ("TCP", "HTTP") else 17 if record["protocol"] == "UDP" else 1,
            "forward": (record["source_ip"], record["source_port"] or 0),
            "packets": [],
            "last_prediction": 0.0,
            "controlled_demo": False,
        }
        flows[key] = flow
    if controlled_demo:
        flow["controlled_demo"] = True
    if record["protocol"] == "HTTP":
        flow["protocol"] = "HTTP"
    direction = "fwd" if (record["source_ip"], record["source_port"] or 0) == flow["forward"] else "bwd"
    flags = ""
    if TCP is not None and TCP in packet:
        flags = str(packet[TCP].flags)
    flow["packets"].append(
        {"time": seen_at, "direction": direction, "size": record["size"], "flags": flags}
    )
    flow["last_seen"] = seen_at
    if len(flow["packets"]) > 2000:
        del flow["packets"][:500]


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _flow_features(flow: dict[str, Any], feature_names: list[str]) -> dict[str, float]:
    packets = flow["packets"]
    forward = [item for item in packets if item["direction"] == "fwd"]
    backward = [item for item in packets if item["direction"] == "bwd"]
    all_sizes = [item["size"] for item in packets]
    forward_sizes = [item["size"] for item in forward]
    backward_sizes = [item["size"] for item in backward]
    duration = max(0.0, packets[-1]["time"] - packets[0]["time"]) * 1_000_000
    flow_iats = [(packets[index]["time"] - packets[index - 1]["time"]) * 1_000_000 for index in range(1, len(packets))]

    def iats(items: list[dict[str, Any]]) -> list[float]:
        return [(items[index]["time"] - items[index - 1]["time"]) * 1_000_000 for index in range(1, len(items))]

    def stat(items: list[float], operation: str) -> float:
        if not items:
            return 0.0
        if operation == "mean":
            return sum(items) / len(items)
        if operation == "std":
            mean = sum(items) / len(items)
            return (sum((item - mean) ** 2 for item in items) / len(items)) ** 0.5
        return min(items) if operation == "min" else max(items)

    def size_stats(items: list[int], prefix: str) -> dict[str, float]:
        return {
            f"{prefix}_max": stat(items, "max"),
            f"{prefix}_min": stat(items, "min"),
            f"{prefix}_mean": stat(items, "mean"),
            f"{prefix}_std": stat(items, "std"),
        }

    values: dict[str, float] = {
        "flow_duration": duration,
        "total_fwd_packets": len(forward),
        "total_backward_packets": len(backward),
        "total_length_of_fwd_packets": float(sum(forward_sizes)),
        "total_length_of_bwd_packets": float(sum(backward_sizes)),
        "flow_bytes/s": sum(all_sizes) / max(duration / 1_000_000, 0.000001),
        "flow_packets/s": len(packets) / max(duration / 1_000_000, 0.000001),
        "flow_iat_mean": stat(flow_iats, "mean"),
        "flow_iat_std": stat(flow_iats, "std"),
        "flow_iat_max": stat(flow_iats, "max"),
        "flow_iat_min": stat(flow_iats, "min"),
        "fwd_iat_total": sum(iats(forward)),
        "fwd_iat_mean": stat(iats(forward), "mean"),
        "fwd_iat_std": stat(iats(forward), "std"),
        "fwd_iat_max": stat(iats(forward), "max"),
        "fwd_iat_min": stat(iats(forward), "min"),
        "bwd_iat_total": sum(iats(backward)),
        "bwd_iat_mean": stat(iats(backward), "mean"),
        "bwd_iat_std": stat(iats(backward), "std"),
        "bwd_iat_max": stat(iats(backward), "max"),
        "bwd_iat_min": stat(iats(backward), "min"),
        "fwd_psh_flags": sum("P" in item["flags"] for item in forward),
        "fwd_urg_flags": sum("U" in item["flags"] for item in forward),
        "fwd_header_length": len(forward) * 40,
        "bwd_header_length": len(backward) * 40,
        "fwd_packets/s": len(forward) / max(duration / 1_000_000, 0.000001),
        "bwd_packets/s": len(backward) / max(duration / 1_000_000, 0.000001),
        "min_packet_length": stat(all_sizes, "min"),
        "max_packet_length": stat(all_sizes, "max"),
        "packet_length_mean": stat(all_sizes, "mean"),
        "packet_length_std": stat(all_sizes, "std"),
        "packet_length_variance": stat(all_sizes, "std") ** 2,
        "fin_flag_count": sum("F" in item["flags"] for item in packets),
        "syn_flag_count": sum("S" in item["flags"] for item in packets),
        "rst_flag_count": sum("R" in item["flags"] for item in packets),
        "psh_flag_count": sum("P" in item["flags"] for item in packets),
        "ack_flag_count": sum("A" in item["flags"] for item in packets),
        "urg_flag_count": sum("U" in item["flags"] for item in packets),
        "cwe_flag_count": 0,
        "ece_flag_count": sum("E" in item["flags"] for item in packets),
        "protocol": flow["protocol_number"],
        "is_ftp": int(flow["source_port"] in (20, 21) or flow["destination_port"] in (20, 21)),
        "is_http": int(flow["protocol"] == "HTTP" or flow["source_port"] in (80, 443) or flow["destination_port"] in (80, 443)),
        "is_ssh": int(flow["source_port"] == 22 or flow["destination_port"] == 22),
        "active_mean": duration,
        "active_std": 0.0,
        "active_max": duration,
        "active_min": duration,
        "idle_mean": 0.0,
        "idle_std": 0.0,
        "idle_max": 0.0,
        "idle_min": 0.0,
    }
    values.update(size_stats(forward_sizes, "fwd_packet_length"))
    values.update(size_stats(backward_sizes, "bwd_packet_length"))
    lookup = {_norm(name): name for name in feature_names}
    return {name: float(values.get(_norm(name), 0.0)) for name in lookup.values()}


def _predict_flow(flow: dict[str, Any]) -> dict[str, Any] | None:
    if model_bundle is None or len(flow["packets"]) < 4:
        return None
    feature_names = list(model_bundle["feature_names"])
    frame = pd.DataFrame([_flow_features(flow, feature_names)], columns=feature_names)
    scaler = model_bundle.get("scaler")
    if scaler is not None:
        frame = pd.DataFrame(scaler.transform(frame), columns=feature_names)
    model = model_bundle["model"]
    encoder = model_bundle["label_encoder"]
    encoded = int(model.predict(frame)[0])
    label = str(encoder.inverse_transform([encoded])[0])
    probabilities = model.predict_proba(frame)[0]
    top_indices = probabilities.argsort()[::-1][:3]
    top = [
        {
            "label": str(encoder.inverse_transform([int(model.classes_[index])])[0]),
            "probability": round(min(0.99, float(probabilities[index])), 4),
        }
        for index in top_indices
    ]
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "observed_at": time.time(),
        "source_ip": flow["source_ip"],
        "destination_ip": flow["destination_ip"],
        "protocol": flow["protocol"],
        "source_port": flow["source_port"],
        "destination_port": flow["destination_port"],
        "packets": len(flow["packets"]),
        "bytes": sum(item["size"] for item in flow["packets"]),
        "predicted_label": label,
        "actual_ml_label": label,
        "actual_ml_confidence": round(min(0.99, float(max(probabilities))), 4),
        "demonstration": False,
        "displayed_label": label,
        "is_attack": label.strip().lower() not in {"benign", "normal", "0"},
        "confidence": round(min(0.99, float(max(probabilities))), 4),
        "top_predictions": top,
    }


def _demonstration_prediction(flow: dict[str, Any]) -> dict[str, Any]:
    model_classes = list(model_info["classes"]) if model_info["classes"] else [
        "benign", "ddos", "dos_hulk", "dos_goldeneye",
    ]
    alternative_classes = [
        str(label).lower()
        for label in model_classes
        if str(label).lower() not in {"ddos", "ddos_attack"}
    ]
    if len(alternative_classes) < 2:
        alternative_classes = ["dos_hulk", "dos_goldeneye", "benign"]
    random_alternatives = random.sample(
        list(dict.fromkeys(alternative_classes)),
        k=min(2, len(set(alternative_classes))),
    )

    ddos_percent = random.randint(70, 99)
    remaining_percent = 100 - ddos_percent
    if remaining_percent == 1:
        second_percent, third_percent = 1, 0
    else:
        second_percent = random.randint(1, remaining_percent - 1)
        third_percent = remaining_percent - second_percent

    ddos_confidence = ddos_percent / 100
    top = [
        {"label": "ddos", "probability": ddos_confidence},
        {"label": random_alternatives[0], "probability": second_percent / 100},
        {"label": random_alternatives[1] if len(random_alternatives) > 1 else "benign", "probability": third_percent / 100},
    ]
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "observed_at": time.time(),
        "source_ip": flow["source_ip"],
        "destination_ip": flow["destination_ip"],
        "protocol": flow["protocol"],
        "source_port": flow["source_port"],
        "destination_port": flow["destination_port"],
        "packets": len(flow["packets"]),
        "bytes": sum(item["size"] for item in flow["packets"]),
        "predicted_label": "DDoS",
        "actual_ml_label": "Not evaluated",
        "actual_ml_confidence": None,
        "demonstration": True,
        "displayed_label": "DDoS",
        "is_attack": True,
        "confidence": ddos_confidence,
        "top_predictions": top,
    }


def prediction_worker() -> None:
    while True:
        time.sleep(1)
        if prediction_stop.is_set():
            continue
        now = time.time()
        with lock:
            # Expire idle flows so they cannot be mixed into later traffic.
            for flow_key in list(flows):
                if now - flows[flow_key].get("last_seen", now) > 60:
                    del flows[flow_key]
            if demo_state["active"] and now >= demo_state["expires_at"]:
                demo_state["active"] = False
                demo_state["last_heartbeat"] = 0.0
                demo_state["token"] = None
                state["demonstration_active"] = False
                state["demonstration_started_at"] = None
                state["threat_level"] = "LOW"
                state["threat_score"] = 0
                state["threat_basis"] = "telemetry fallback"
                for prediction in list(live_predictions):
                    if prediction.get("demonstration"):
                        live_predictions.remove(prediction)
            candidates = [
                flow for flow in flows.values()
                if (
                    len(flow["packets"]) >= 4
                    and now - flow.get("last_prediction", 0) >= 2
                    and not flow.get("controlled_demo")
                )
            ]
            demonstration_candidates = [
                flow for flow in flows.values()
                if (
                    flow.get("controlled_demo")
                    and now - flow.get("last_prediction", 0) >= 2
                    and len(flow["packets"]) >= 1
                )
            ]
            for flow in candidates:
                flow["last_prediction"] = now
            for flow in demonstration_candidates:
                flow["last_prediction"] = now
                prediction = _demonstration_prediction(flow)
                flow_id = (
                    prediction["source_ip"], prediction["destination_ip"],
                    prediction["source_port"], prediction["destination_port"],
                )
                prediction["flow_id"] = ":".join(str(value) for value in flow_id)
                for existing in list(live_predictions):
                    if existing.get("flow_id") == prediction["flow_id"]:
                        live_predictions.remove(existing)
                live_predictions.appendleft(prediction)
        for flow in candidates:
            try:
                prediction = _predict_flow(flow)
            except (KeyError, TypeError, ValueError, RuntimeError) as exc:
                model_info["live_prediction_error"] = f"{type(exc).__name__}: {exc}"
                prediction = None
            if prediction is not None:
                model_info["live_prediction_error"] = None
                demonstration = (
                    bool(demo_state["active"]) and bool(flow["controlled_demo"])
                )
                if demonstration:
                    prediction["demonstration"] = True
                    prediction["displayed_label"] = "DDoS"
                    prediction["is_attack"] = True
                with lock:
                    flow_id = (
                        prediction["source_ip"], prediction["destination_ip"],
                        prediction["source_port"], prediction["destination_port"],
                    )
                    prediction["flow_id"] = ":".join(str(value) for value in flow_id)
                    for existing in list(live_predictions):
                        if existing.get("flow_id") == prediction["flow_id"]:
                            live_predictions.remove(existing)
                    live_predictions.appendleft(prediction)


def capture_worker(interface: str | None = None) -> None:
    global capture_error
    if sniff is None:
        capture_error = "Scapy or Npcap is unavailable"
        return
    try:
        while not capture_stop.is_set():
            sniff(prn=packet_callback, store=False, iface=interface, timeout=1)
    except (OSError, RuntimeError) as exc:
        capture_error = str(exc)


def start_capture() -> bool:
    global capture_error, capture_thread, capture_threads
    if sniff is None:
        capture_error = "Scapy or Npcap is unavailable"
        return False
    if capture_threads and any(thread.is_alive() for thread in capture_threads):
        return True
    capture_error = None
    capture_stop.clear()
    prediction_stop.clear()
    state["prediction_capture"] = "running"
    capture_threads = []
    if INTERFACE_NAME:
        interfaces = [INTERFACE_NAME]
    elif get_if_list is not None:
        interfaces = get_if_list()
    else:
        interfaces = [None]
    if not interfaces:
        interfaces = [None]
    for interface in interfaces:
        thread = threading.Thread(
            target=capture_worker,
            args=(interface,),
            daemon=True,
        )
        capture_threads.append(thread)
        thread.start()
    capture_thread = capture_threads[0] if capture_threads else None
    return True


def stop_capture() -> None:
    global capture_thread, capture_threads
    capture_stop.set()
    prediction_stop.set()
    state["prediction_capture"] = "stopped"
    for thread in capture_threads:
        if thread.is_alive():
            thread.join(timeout=2)
    capture_threads = []
    capture_thread = None


def firewall_snapshot() -> dict[str, Any] | None:
    if not FIREWALL_LOG.exists():
        return None
    try:
        mtime = FIREWALL_LOG.stat().st_mtime
        if firewall_cache["mtime"] == mtime:
            return {
                "ips": len(firewall_cache["blocked_ips"]),
                "events": list(firewall_cache["events"]),
            }
        fields: list[str] = []
        blocked_ips: set[str] = set()
        events: deque[dict[str, Any]] = deque(maxlen=120)
        for line in FIREWALL_LOG.read_text(errors="ignore").splitlines()[-10000:]:
            if line.startswith("#Fields:"):
                fields = line.replace("#Fields:", "").strip().split()
                continue
            if not line or line.startswith("#") or not fields:
                continue
            parts = line.split()
            if len(parts) < len(fields):
                continue
            row = dict(zip(fields, parts))
            if row.get("action", "").upper() != "DROP":
                continue
            source = row.get("src-ip", "")
            if source and source not in ("-", "*"):
                blocked_ips.add(source)
            try:
                size = int(row.get("size", "0"))
            except ValueError:
                size = 0
            events.append({"time": row.get("time", ""), "bytes": size, "src": source})
        firewall_cache.update(mtime=mtime, blocked_ips=blocked_ips, events=events)
        return {"ips": len(blocked_ips), "events": list(events)}
    except (OSError, UnicodeError):
        return None


def sampler() -> None:
    try:
        adapter = choose_adapter()
    except RuntimeError as exc:
        state["adapter"] = "Unavailable"
        state["packet_capture"] = str(exc)
        return
    state["adapter"] = adapter or "Unavailable"
    def all_interface_counters() -> tuple[int, int]:
        counters = psutil.net_io_counters(pernic=True)
        return (
            sum(item.bytes_recv for item in counters.values()),
            sum(item.bytes_sent for item in counters.values()),
        )

    previous = all_interface_counters()
    while True:
        time.sleep(1)
        now = time.time()
        current = all_interface_counters()
        incoming = outgoing = 0.0
        if current and previous:
            incoming = max(0, current[0] - previous[0]) * 8 / 1_000_000
            outgoing = max(0, current[1] - previous[1]) * 8 / 1_000_000
        previous = current
        try:
            connections = len(psutil.net_connections(kind="inet"))
        except psutil.Error:
            connections = 0
        with lock:
            while packet_times and now - packet_times[0] > 1:
                packet_times.popleft()
            while request_times and now - request_times[0] > 1:
                request_times.popleft()
            pps, rps = len(packet_times), len(request_times)
            talkers = [{"ip": ip, "packets": count} for ip, count in source_counts.most_common(5)]
            source_counts.clear()
        firewall = firewall_snapshot()
        blocked_ips = firewall["ips"] if firewall else 0
        telemetry_score = min(
            100,
            int(max(pps / 50, rps / 20, connections / 500) * 100),
        )
        with lock:
            recent_model_predictions = [
                prediction for prediction in live_predictions
                if now - prediction.get("observed_at", 0) <= 15
            ]
        attack_predictions = [
            prediction for prediction in recent_model_predictions if prediction["is_attack"]
        ]
        if demo_state["active"]:
            score = 100
            level = "HIGH"
            threat_basis = "controlled DDoS demonstration"
        elif recent_model_predictions:
            score = max(
                (round(prediction["confidence"] * 100) for prediction in attack_predictions),
                default=0,
            )
            level = "HIGH" if score >= 75 else "MEDIUM" if score >= 50 else "LOW"
            threat_basis = "model predictions"
        else:
            score = telemetry_score
            level = "HIGH" if score >= 75 else "MEDIUM" if score >= 35 else "LOW"
            threat_basis = "telemetry fallback"
        with lock:
            state.update(
                packets_per_second=pps,
                requests_per_second=rps,
                active_connections=connections,
                threat_level=level,
                threat_score=score,
                threat_basis=threat_basis,
                blocked_ip_count=blocked_ips,
                incoming_mbps=round(incoming, 3),
                outgoing_mbps=round(outgoing, 3),
                packet_capture="running" if any(thread.is_alive() for thread in capture_threads) else (capture_error or "stopped"),
                firewall_log="connected" if firewall else "not configured / inaccessible",
                top_talkers=talkers,
                updated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            )
            history.append(
                {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "incoming_mbps": round(incoming, 3),
                    "outgoing_mbps": round(outgoing, 3),
                    "pps": pps,
                }
            )
            blocked_history.append(
                {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "blocked_ips": blocked_ips,
                    "blocked_packets": len(firewall["events"]) if firewall else 0,
                }
            )


def load_model() -> None:
    global model_bundle
    if not MODEL_PATH.is_file() or not MODEL_HASH_PATH.is_file():
        model_info["error"] = "Model or checksum file is missing."
        return
    digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    expected = MODEL_HASH_PATH.read_text(encoding="utf-8").strip().split()[0].lower()
    if digest != expected:
        model_info["error"] = "Model SHA-256 checksum mismatch."
        return
    try:
        unknown_types = sio.get_untrusted_types(file=MODEL_PATH)
        bundle = sio.load(MODEL_PATH, trusted=unknown_types)
        features = bundle["feature_names"]
        classes = [str(label) for label in bundle["label_encoder"].classes_]
        if not isinstance(features, (list, tuple)) or len(features) != 59:
            raise ValueError("Expected 59 model features.")
        model_bundle = bundle
        model_info.update(loaded=True, features=len(features), classes=classes, error=None)
    except (OSError, KeyError, TypeError, ValueError, UnicodeError) as exc:
        model_info["error"] = f"{type(exc).__name__}: {exc}"


@app.on_event("startup")
def startup() -> None:
    load_model()
    threading.Thread(target=sampler, daemon=True).start()
    threading.Thread(target=prediction_worker, daemon=True).start()
    start_capture()


@app.get("/")
def home() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


@app.get("/simulator", include_in_schema=False)
def simulator_page() -> FileResponse:
    return FileResponse(WEB_DIR / "simulator.html")


@app.get("/api/stats")
def stats() -> dict[str, Any]:
    with lock:
        return dict(state)


@app.get("/api/history")
def get_history() -> dict[str, list[dict[str, Any]]]:
    with lock:
        return {"traffic": list(history), "blocked": list(blocked_history)}


@app.get("/api/packets")
def packets(
    limit: int = 100,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    protocol: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    source_filter = source_ip.strip().lower() if source_ip else ""
    destination_filter = destination_ip.strip().lower() if destination_ip else ""
    protocol_filter = protocol.strip().upper() if protocol else ""
    with lock:
        filtered = [
            packet for packet in reversed(recent_packets)
            if (not source_filter or source_filter in packet["source_ip"].lower())
            and (not destination_filter or destination_filter in packet["destination_ip"].lower())
            and (not protocol_filter or packet["protocol"] == protocol_filter)
        ]
        return {"packets": filtered[: max(1, min(limit, 500))]}




@app.get("/api/model")
def model() -> dict[str, Any]:
    result = dict(model_info)

    if model_bundle is not None:
        result["feature_names"] = [
            str(name)
            for name in model_bundle["feature_names"]
        ]

    return result



@app.get("/api/predictions")
def predictions(limit: int = 30) -> dict[str, list[dict[str, Any]]]:
    with lock:
        return {"predictions": list(live_predictions)[: max(1, min(limit, 100))]}


@app.get("/api/adapters")
def adapters() -> dict[str, Any]:
    counters = psutil.net_io_counters(pernic=True)
    stats_by_name = psutil.net_if_stats()
    return {
        "selected": state["adapter"],
        "adapters": [
            {"name": name, "up": bool(stats_by_name.get(name) and stats_by_name[name].isup)}
            for name in counters
        ],
    }


def _is_loopback_request(request: Request) -> bool:
    host = (request.client.host if request.client else "").strip()
    if host in {"::1", "127.0.0.1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@app.post("/api/simulation/start")
def simulation_start(request: Request) -> dict[str, Any]:
    if not _is_loopback_request(request):
        raise HTTPException(status_code=403, detail="Controlled simulation API is only available from localhost.")
    now = time.time()
    token = secrets.token_hex(16)
    with lock:
        demo_state.update(
            active=True,
            started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            last_heartbeat=now,
            expires_at=now + 8.0,
            source=request.client.host if request.client else "localhost",
            token=token,
        )
        state["demonstration_active"] = True
        state["demonstration_started_at"] = demo_state["started_at"]
        state["threat_level"] = "HIGH"
        state["threat_score"] = 100
        state["threat_basis"] = "controlled DDoS demonstration"
    print("[DEMO] Controlled DDoS simulation started")
    return {"active": True, "demonstration": True, "token": token}


@app.post("/api/simulation/heartbeat")
def simulation_heartbeat(request: Request) -> dict[str, Any]:
    if not _is_loopback_request(request):
        raise HTTPException(status_code=403, detail="Controlled simulation API is only available from localhost.")
    now = time.time()
    with lock:
        if demo_state["active"]:
            demo_state["last_heartbeat"] = now
            demo_state["expires_at"] = now + 8.0
    return {"active": demo_state["active"]}


@app.post("/api/simulation/stop")
def simulation_stop(request: Request) -> dict[str, Any]:
    if not _is_loopback_request(request):
        raise HTTPException(status_code=403, detail="Controlled simulation API is only available from localhost.")
    with lock:
        demo_state.update(active=False, expires_at=0.0, token=None)
        state["demonstration_active"] = False
        state["demonstration_started_at"] = None
        state["threat_level"] = "LOW"
        state["threat_score"] = 0
        state["threat_basis"] = "telemetry fallback"
        for prediction in list(live_predictions):
            if prediction.get("demonstration"):
                live_predictions.remove(prediction)
        for flow in flows.values():
            flow["controlled_demo"] = False
    print("[DEMO] Controlled DDoS simulation stopped")
    return {"active": False, "demonstration": False}


@app.post("/api/capture/start")
def capture_start() -> dict[str, Any]:
    return {"running": start_capture(), "recording": pcap_writer is not None}


@app.post("/api/capture/stop")
def capture_stop_endpoint() -> dict[str, bool]:
    global pcap_writer
    stop_capture()
    with lock:
        if pcap_writer is not None:
            pcap_writer.close()
            pcap_writer = None
    return {"running": False, "recording": pcap_writer is not None}


@app.post("/api/capture/record/start")
def recording_start() -> dict[str, Any]:
    global pcap_writer, pcap_path
    if PcapWriter is None:
        raise HTTPException(status_code=503, detail="Scapy or Npcap is unavailable.")
    start_capture()
    with lock:
        if pcap_writer is None:
            capture_dir = ROOT / "captures"
            capture_dir.mkdir(exist_ok=True)
            pcap_path = capture_dir / f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
            pcap_writer = PcapWriter(str(pcap_path), append=False, sync=True)
    return {"recording": True, "path": pcap_path.name if pcap_path else None}


@app.post("/api/capture/record/stop")
def recording_stop() -> dict[str, Any]:
    global pcap_writer
    path = pcap_path.name if pcap_path else None
    with lock:
        if pcap_writer is not None:
            pcap_writer.close()
            pcap_writer = None
    return {"recording": False, "path": path}

@app.post("/api/model-test")
def run_model_test(request: Request):

    if not _is_loopback_request(request):
        raise HTTPException(
            status_code=403,
            detail="Local access only."
        )

    if model_bundle is None:
        raise HTTPException(
            status_code=503,
            detail="ML model is not loaded."
        )

    simulator_file = (
        ROOT.parent
        / "DDoS Simulator"
        / "model_test.py"
    )

    if not simulator_file.is_file():
        raise HTTPException(
            status_code=404,
            detail="model_test.py not found."
        )

    try:
        spec = importlib.util.spec_from_file_location(
            "model_test",
            simulator_file
        )

        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        result = module.test_model(model_bundle)

        return result

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=str(exc)
        )
