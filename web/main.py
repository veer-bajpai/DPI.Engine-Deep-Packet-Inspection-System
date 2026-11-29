import asyncio
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import LongTable, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

app = FastAPI()
UPLOAD_DIR = Path(tempfile.gettempdir()) / "dpi_uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
MAX_SIZE_MB = 5
DPI_WORKER_COUNT = 4
PROGRESS_PATTERN = re.compile(r"DPI_PROGRESS completed=(\d+)")
DLT_EN10MB = 1
DLT_IEEE802_15_4_NOFCS = 195


class FlowNote(BaseModel):
    source: str = Field(min_length=1, max_length=128)
    destination: str = Field(min_length=1, max_length=128)
    protocol: str = Field(min_length=1, max_length=16)
    application: str = Field(min_length=1, max_length=64)
    domain: str = Field(default="", max_length=253)
    action: str = Field(min_length=1, max_length=10)
    packets: int = Field(ge=0)
    bytes: int = Field(ge=0)


class ExportNotesRequest(BaseModel):
    capture_name: str = Field(default="Capture", max_length=255)
    report: str = Field(min_length=1, max_length=2_000_000)
    flows: list[FlowNote] = Field(default_factory=list)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def home():
    return Path("web/static/index.html").read_text(encoding="utf-8")


def pcap_records(capture):
    if len(capture) < 24:
        raise ValueError("Capture is shorter than a PCAP global header.")

    if capture[:4] == b"\xd4\xc3\xb2\xa1":
        byte_order = "<"
    elif capture[:4] == b"\xa1\xb2\xc3\xd4":
        byte_order = ">"
    else:
        raise ValueError("Not a supported classic PCAP file.")

    snaplen = struct.unpack_from(byte_order + "I", capture, 16)[0]
    link_type = struct.unpack_from(byte_order + "I", capture, 20)[0] & 0xFFFF
    offset = 24
    while offset < len(capture):
        if len(capture) - offset < 16:
            raise ValueError("Capture contains a truncated packet header.")
        included_length = struct.unpack_from(byte_order + "I", capture, offset + 8)[0]
        if included_length > snaplen or included_length > 65535:
            raise ValueError("Capture contains an invalid packet length.")

        packet_start = offset + 16
        packet_end = packet_start + included_length
        if packet_end > len(capture):
            raise ValueError("Capture contains a truncated packet payload.")
        yield link_type, capture[packet_start:packet_end]
        offset = packet_end


def pcap_link_type(capture):
    if len(capture) < 24:
        raise ValueError("Capture is shorter than a PCAP global header.")
    if capture[:4] == b"\xd4\xc3\xb2\xa1":
        byte_order = "<"
    elif capture[:4] == b"\xa1\xb2\xc3\xd4":
        byte_order = ">"
    else:
        raise ValueError("Not a supported classic PCAP file.")
    return struct.unpack_from(byte_order + "I", capture, 20)[0] & 0xFFFF


def decode_rpl_dio_frame(frame):
    if len(frame) < 53:
        return None

    frame_control = int.from_bytes(frame[:2], "little")
    frame_type = frame_control & 0x7
    frame_version = (frame_control >> 12) & 0x3
    destination_mode = (frame_control >> 10) & 0x3
    source_mode = (frame_control >> 14) & 0x3
    sequence_suppressed = bool(frame_control & 0x0100)
    pan_id_compressed = bool(frame_control & 0x0040)
    if (
        (frame_type, frame_version, destination_mode, source_mode) != (1, 2, 3, 3)
        or sequence_suppressed
        or pan_id_compressed
    ):
        return None

    iphc_dispatch = frame[21]
    iphc_flags = frame[22]
    supported_iphc = (
        iphc_dispatch & 0xE0 == 0x60
        and (iphc_dispatch >> 3) & 0x3 == 0x3
        and (iphc_dispatch >> 2) & 0x1 == 0
        and iphc_dispatch & 0x3 == 0x2
        and (iphc_flags >> 7) & 0x1 == 0
        and (iphc_flags >> 6) & 0x1 == 0
        and (iphc_flags >> 4) & 0x3 == 0x3
        and (iphc_flags >> 3) & 0x1 == 1
        and (iphc_flags >> 2) & 0x1 == 0
        and iphc_flags & 0x3 == 0x3
    )
    if not supported_iphc or frame[23] != 58:
        return None
    if frame[25] != 155 or frame[26] != 1:
        return None

    source_eui64 = frame[13:21]
    source_iid = int.from_bytes(source_eui64, "little") ^ (0x02 << 56)
    source_address = str(IPv6Address((0xFE80 << 112) | source_iid))
    destination_address = str(IPv6Address((0xFF02 << 112) | frame[24]))
    body = frame[29:]
    if len(body) < 24:
        return None

    dodag_id = str(IPv6Address(body[8:24]))
    options = []
    truncated_options = 0
    offset = 24
    option_names = {
        0: "Pad1",
        1: "PadN",
        2: "Metric Container",
        3: "Route Information",
        4: "DODAG Configuration",
        5: "RPL Target",
        6: "Transit Information",
        7: "Solicited Information",
        8: "Prefix Information",
        9: "RPL Target Descriptor",
    }
    while offset < len(body):
        option_type = body[offset]
        if option_type == 0:
            options.append({"name": option_names[0], "length": 0, "truncated": False})
            offset += 1
            continue
        if offset + 2 > len(body):
            truncated_options += 1
            options.append({"name": option_names.get(option_type, f"Option {option_type}"), "length": None, "truncated": True})
            break
        option_length = body[offset + 1]
        option_end = offset + 2 + option_length
        truncated = option_end > len(body)
        options.append({
            "name": option_names.get(option_type, f"Option {option_type}"),
            "length": option_length,
            "truncated": truncated,
        })
        if truncated:
            truncated_options += 1
            break
        offset = option_end

    dio_flags = body[4]
    return {
        "source": source_address,
        "destination": destination_address,
        "protocol": "ICMPv6/RPL",
        "application": "RPL DIO",
        "domain": f"Instance {body[0]} / Rank {int.from_bytes(body[2:4], 'big')} / DODAG {dodag_id}",
        "action": "OBSERVED",
        "packets": 1,
        "bytes": len(frame),
        "instance": body[0],
        "version": body[1],
        "rank": int.from_bytes(body[2:4], "big"),
        "grounded": bool(dio_flags & 0x80),
        "mode_of_operation": (dio_flags >> 3) & 0x7,
        "preference": dio_flags & 0x7,
        "dtsn": body[5],
        "dodag_id": dodag_id,
        "options": options,
        "truncated_options": truncated_options,
    }


def inspect_rpl_capture(capture):
    return [
        flow
        for link_type, packet in pcap_records(capture)
        if link_type == DLT_IEEE802_15_4_NOFCS
        for flow in [decode_rpl_dio_frame(packet)]
        if flow is not None
    ]


def count_inspectable_packets(capture):
    records = list(pcap_records(capture))
    if not records:
        return 0
    link_type = records[0][0]
    if link_type == DLT_IEEE802_15_4_NOFCS:
        return sum(decode_rpl_dio_frame(packet) is not None for _, packet in records)
    if link_type != DLT_EN10MB:
        return 0

    count = 0
    for _, packet in records:
        if len(packet) >= 34 and packet[12:14] == b"\x08\x00":
            ip_start = 14
            ip_header_length = (packet[ip_start] & 0x0F) * 4
            if (packet[ip_start] >> 4) == 4 and ip_header_length >= 20:
                transport_start = ip_start + ip_header_length
                if packet[23] == 6 and len(packet) >= transport_start + 20:
                    tcp_header_length = (packet[transport_start + 12] >> 4) * 4
                    if tcp_header_length >= 20 and len(packet) >= transport_start + tcp_header_length:
                        count += 1
                elif packet[23] == 17 and len(packet) >= transport_start + 8:
                    count += 1
    return count


def analyze_rpl_capture(capture):
    flows = inspect_rpl_capture(capture)
    if not flows:
        raise ValueError("No supported 6LoWPAN-compressed IPv6 RPL DIO frames were found.")

    report_lines = [
        "IEEE 802.15.4 / 6LoWPAN RPL INSPECTION REPORT",
        f"Total Packets: {len(flows)}",
        f"RPL DIO Messages: {len(flows)}",
        f"Truncated RPL Options: {sum(flow['truncated_options'] for flow in flows)}",
        "",
    ]
    events = [{"type": "start", "protocol": "RPL", "total_packets": len(flows), "workers": 0}]
    for index, flow in enumerate(flows, 1):
        options = ", ".join(
            option["name"] + (" (truncated)" if option["truncated"] else "")
            for option in flow["options"]
        ) or "None"
        report_lines.extend([
            f"DIO {index}: {flow['source']} -> {flow['destination']}",
            f"  Instance: {flow['instance']}  Version: {flow['version']}  Rank: {flow['rank']}",
            f"  DODAG ID: {flow['dodag_id']}  DTSN: {flow['dtsn']}",
            f"  Options: {options}",
        ])
        events.append({"type": "flow", "flow": flow})
        events.append({
            "type": "progress",
            "completed_packets": index,
            "total_packets": len(flows),
            "elapsed_seconds": 0,
            "packets_per_second": 0,
        })
    events.append({
        "type": "complete",
        "protocol": "RPL",
        "report": "\n".join(report_lines),
        "packets": len(flows),
        "workers": 0,
        "flow_count": len(flows),
    })
    return events


def sse_event(payload):
    return f"data: {json.dumps(payload, ensure_ascii=True)}\n\n"


ENGINE_APPS = (
    "HTTP", "HTTPS", "DNS", "TLS", "QUIC", "Google", "Facebook", "YouTube", "Twitter/X",
    "Instagram", "Netflix", "Amazon", "Microsoft", "Apple", "WhatsApp", "Telegram",
    "TikTok", "Spotify", "Zoom", "Discord", "GitHub", "Cloudflare",
)
DOMAIN_RULE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
FP_STOPPED = re.compile(r"\[FP(\d+)\] Stopped \(processed (\d+) packets\)")
LB_STARTED = re.compile(r"\[LB(\d+)\] Started \(serving FP(\d+)-FP(\d+)\)")


class EngineOptions(BaseModel):
    block_apps: list[str] = Field(default_factory=list)
    block_ips: list[str] = Field(default_factory=list)
    block_domains: list[str] = Field(default_factory=list)
    lbs: int = 2
    fps: int = 2

    @property
    def workers(self):
        return self.lbs * self.fps

    def args(self):
        argv = []
        for app_name in self.block_apps:
            argv += ["--block-app", app_name]
        for ip in self.block_ips:
            argv += ["--block-ip", ip]
        for domain in self.block_domains:
            argv += ["--block-domain", domain]
        return argv + ["--lbs", str(self.lbs), "--fps", str(self.fps)]


def _split(values):
    out = []
    for value in values or []:
        out += [part for part in re.split(r"[\s,]+", value.strip()) if part]
    return out


def parse_engine_options(block_app=None, block_ip=None, block_domain=None, lbs=2, fps=2):
    """Validate dashboard policy fields before they reach the engine's argv."""
    apps = _split(block_app)
    for name in apps:
        if name not in ENGINE_APPS:
            raise HTTPException(400, f"Unknown application '{name}'.")
    ips = _split(block_ip)
    for ip in ips:
        try:
            IPv4Address(ip)
        except ValueError:
            raise HTTPException(400, f"'{ip}' is not an IPv4 address.") from None
    domains = [d.lower() for d in _split(block_domain)]
    for domain in domains:
        if len(domain) > 253 or not DOMAIN_RULE.match(domain):
            raise HTTPException(400, f"'{domain}' is not a domain or *.domain pattern.")
    if not (1 <= lbs <= 4 and 1 <= fps <= 4):
        raise HTTPException(400, "Load balancers and fast paths per balancer must each be 1 to 4.")
    if len(apps) + len(ips) + len(domains) > 64:
        raise HTTPException(400, "At most 64 rules per run.")
    return EngineOptions(block_apps=apps, block_ips=ips, block_domains=domains, lbs=lbs, fps=fps)


def find_engine():
    engine_candidates = (
        Path("./dpi_engine.exe"),
        Path("./build/Debug/dpi_engine.exe"),
        Path("./build/Release/dpi_engine.exe"),
        Path("./dpi_engine"),
        Path("./build/dpi_engine"),
    )
    return next((candidate for candidate in engine_candidates if candidate.is_file()), None)


async def engine_events(input_path, output_path, total_packets, options=None):
    """Run the C++ engine on a capture and yield dashboard events as dicts."""
    options = options or EngineOptions()
    process = None
    lines = []
    flow_records = []
    fp_processed = {}
    started_at = time.perf_counter()
    try:
        engine_path = find_engine()
        if engine_path is None:
            raise FileNotFoundError("DPI engine executable was not found.")

        process = subprocess.Popen(
            [str(engine_path.resolve()), str(input_path), str(output_path), *options.args()],
            stdout=asyncio.subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        if process.stdout is None:
            raise RuntimeError("DPI process stdout pipe was not created.")
        started_at = time.perf_counter()
        yield {
            "type": "start",
            "total_packets": total_packets,
            "workers": options.workers,
            "lbs": options.lbs,
            "fps": options.fps,
            "rules": options.model_dump(exclude={"lbs", "fps"}),
        }

        while line := await asyncio.to_thread(process.stdout.readline):
            text = line.decode("utf-8", errors="replace").rstrip()
            if text.startswith("DPI_FLOW\t"):
                fields = text.split("\t")
                if len(fields) != 11:
                    raise ValueError("The DPI engine returned a malformed flow record.")
                flow = {
                    "source": f"{fields[1]}:{int(fields[2])}",
                    "destination": f"{fields[3]}:{int(fields[4])}",
                    "protocol": fields[5],
                    "application": fields[6],
                    "domain": fields[7],
                    "action": fields[8],
                    "packets": int(fields[9]),
                    "bytes": int(fields[10]),
                }
                flow_records.append(flow)
                yield {"type": "flow", "flow": flow}
                continue

            lines.append(text)
            yield {"type": "log", "line": text}

            progress = PROGRESS_PATTERN.search(text)
            stopped = FP_STOPPED.search(text)
            lb_started = LB_STARTED.search(text)
            if progress:
                completed = int(progress.group(1))
                elapsed = max(time.perf_counter() - started_at, 0.000001)
                yield {
                    "type": "progress",
                    "completed_packets": completed,
                    "total_packets": total_packets,
                    "elapsed_seconds": elapsed,
                    "packets_per_second": completed / elapsed,
                }
            elif stopped:
                fp_processed[int(stopped.group(1))] = int(stopped.group(2))
                yield {"type": "worker", "role": "FP", "index": int(stopped.group(1)), "processed": int(stopped.group(2))}
            elif lb_started:
                yield {"type": "worker", "role": "LB", "index": int(lb_started.group(1)),
                       "serves": [int(lb_started.group(2)), int(lb_started.group(3))]}
            elif "All threads started" in text:
                yield {"type": "stage", "stage": "workers", "message": "Worker pool online"}
            elif "Starting packet processing" in text:
                yield {"type": "stage", "stage": "inspection", "message": "Reading and inspecting packets"}
            elif "Finished reading" in text:
                yield {"type": "stage", "stage": "draining", "message": "Capture read complete; draining worker queues"}

        return_code = await asyncio.to_thread(process.wait)
        report = "\n".join(lines)
        if return_code != 0:
            details = next((line for line in reversed(lines) if line.strip()), "Engine exited without a report.")
            yield {"type": "error", "message": details}
            return

        benchmark = re.search(r"Benchmark: packets=(\d+).*?elapsed_seconds=([\d.]+).*?packets_per_second=([\d.]+).*?fast_path_workers=(\d+)", report)
        yield {
            "type": "complete",
            "report": report,
            "packets": int(benchmark.group(1)) if benchmark else total_packets,
            "elapsed_seconds": float(benchmark.group(2)) if benchmark else time.perf_counter() - started_at,
            "packets_per_second": float(benchmark.group(3)) if benchmark else 0,
            "workers": int(benchmark.group(4)) if benchmark else options.workers,
            "lbs": options.lbs,
            "fps": options.fps,
            "fp_processed": [fp_processed.get(i, 0) for i in range(options.workers)],
            "flow_count": len(flow_records),
        }
    except OSError as error:
        details = str(error).strip() or type(error).__name__
        yield {
            "type": "error",
            "message": f"The DPI process could not launch: {details}. Build the Windows CMake target or run the Docker/Linux demo.",
        }
    except Exception as error:
        details = str(error).strip() or type(error).__name__
        yield {"type": "error", "message": details}
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            await asyncio.to_thread(process.wait)


def stream_engine(input_path, output_path, total_packets, cleanup_input, options=None):
    async def generate_events():
        try:
            capture = input_path.read_bytes()
            if pcap_link_type(capture) == DLT_IEEE802_15_4_NOFCS:
                for event in analyze_rpl_capture(capture):
                    yield sse_event(event)
                return
            async for event in engine_events(input_path, output_path, total_packets, options):
                yield sse_event(event)
        except Exception as error:
            details = str(error).strip() or type(error).__name__
            yield sse_event({"type": "error", "message": details})
        finally:
            if cleanup_input:
                input_path.unlink(missing_ok=True)
            output_path.unlink(missing_ok=True)

    return StreamingResponse(
        generate_events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/analyze-stream")
async def analyze_stream(
    file: UploadFile = File(...),
    block_app: list[str] = Form(default=[]),
    block_ip: list[str] = Form(default=[]),
    block_domain: list[str] = Form(default=[]),
    lbs: int = Form(default=2),
    fps: int = Form(default=2),
):
    options = parse_engine_options(block_app, block_ip, block_domain, lbs, fps)
    contents = await file.read()
    if len(contents) > MAX_SIZE_MB * 1024 * 1024:
        raise HTTPException(413, f"File exceeds {MAX_SIZE_MB}MB limit")
    try:
        total_packets = count_inspectable_packets(contents)
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
    if total_packets == 0:
        raise HTTPException(400, "Capture has no supported IPv4 TCP/UDP packets.")

    job_id = str(uuid.uuid4())
    input_path = UPLOAD_DIR / f"{job_id}_in.pcap"
    output_path = UPLOAD_DIR / f"{job_id}_out.pcap"
    input_path.write_bytes(contents)
    return stream_engine(input_path, output_path, total_packets, cleanup_input=True, options=options)


@app.post("/analyze-sample-stream")
async def analyze_sample_stream(
    block_app: list[str] = Form(default=[]),
    block_ip: list[str] = Form(default=[]),
    block_domain: list[str] = Form(default=[]),
    lbs: int = Form(default=2),
    fps: int = Form(default=2),
):
    options = parse_engine_options(block_app, block_ip, block_domain, lbs, fps)
    input_path = Path("test_dpi.pcap").resolve()
    if not input_path.is_file():
        raise HTTPException(404, "Bundled sample capture is missing.")
    try:
        total_packets = count_inspectable_packets(input_path.read_bytes())
    except ValueError as error:
        raise HTTPException(400, str(error)) from error

    output_path = UPLOAD_DIR / f"{uuid.uuid4()}_sample_out.pcap"
    return stream_engine(input_path, output_path, total_packets, cleanup_input=False, options=options)


@app.post("/analyze-rpl-sample-stream")
async def analyze_rpl_sample_stream():
    input_path = Path(
        "tests/fixtures/rpl-dio-mc-nsa-optional-tlv-dissector-sample.pcap"
    ).resolve()
    if not input_path.is_file():
        raise HTTPException(404, "Bundled RPL sample capture is missing.")
    try:
        total_packets = count_inspectable_packets(input_path.read_bytes())
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
    if total_packets == 0:
        raise HTTPException(400, "Bundled capture contains no supported RPL DIO frames.")

    output_path = UPLOAD_DIR / f"{uuid.uuid4()}_rpl_sample_out.pcap"
    return stream_engine(input_path, output_path, total_packets, cleanup_input=False)


# ---------------------------------------------------------------------------
# System analysis: the machine this server runs on
# ---------------------------------------------------------------------------

SYSTEM_ANALYSIS_ENV = "DPI_ENABLE_SYSTEM_ANALYSIS"
_system_run_lock = asyncio.Lock()


def system_analysis_allowed(request: Request):
    """Process and socket inventories are sensitive. Allow them only to a
    browser on the same machine, unless the operator opts in explicitly."""
    flag = os.environ.get(SYSTEM_ANALYSIS_ENV, "").strip().lower()
    if flag in {"0", "false", "off", "no"}:
        return False, "System analysis is turned off on this server."
    if flag in {"1", "true", "on", "yes"}:
        return True, ""
    client = request.client.host if request.client else ""
    if client in {"127.0.0.1", "::1", "localhost", "testclient"}:
        return True, ""
    return False, (
        "System analysis only runs for a browser on the same machine as the server. "
        f"Run the dashboard locally, or set {SYSTEM_ANALYSIS_ENV}=1 if you really want to expose it."
    )


@app.get("/system-analysis/status")
def system_analysis_status(request: Request):
    allowed, reason = system_analysis_allowed(request)
    from web.system_analysis import _is_admin
    try:
        import scapy  # noqa: F401
        scapy_ok = True
    except Exception:
        scapy_ok = False
    return {
        "allowed": allowed,
        "reason": reason,
        "host": socket.gethostname() if allowed else None,
        "capture_available": scapy_ok,
        "is_admin": _is_admin() if allowed else None,
        "engine_found": find_engine() is not None,
        "busy": _system_run_lock.locked(),
    }


class SystemAnalysisRequest(BaseModel):
    duration: int = Field(default=20, ge=5, le=120)
    capture: bool = False
    resolve_dns: bool = True


@app.post("/system-analysis-stream")
async def system_analysis_stream(request: Request, payload: SystemAnalysisRequest | None = None):
    allowed, reason = system_analysis_allowed(request)
    if not allowed:
        raise HTTPException(403, reason)
    if _system_run_lock.locked():
        raise HTTPException(409, "A system analysis is already running.")
    payload = payload or SystemAnalysisRequest()
    from web.system_analysis import system_events

    async def run_engine(input_path, output_path, total_packets):
        async for event in engine_events(input_path, output_path, total_packets):
            yield event

    async def generate():
        async with _system_run_lock:
            try:
                async for event in system_events(payload.duration, payload.capture, payload.resolve_dns, run_engine, UPLOAD_DIR):
                    if await request.is_disconnected():
                        break
                    yield sse_event(event)
            except Exception as error:
                details = str(error).strip() or type(error).__name__
                yield sse_event({"type": "error", "message": details})

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/export-pdf")
def export_pdf(payload: ExportNotesRequest):
    if len(payload.flows) > 100_000:
        raise HTTPException(413, "Flow count exceeds the PDF export limit.")

    palette = {
        "forest": colors.HexColor("#143a31"),
        "green": colors.HexColor("#286b59"),
        "muted": colors.HexColor("#61756a"),
        "line": colors.HexColor("#d8e0d8"),
        "paper": colors.HexColor("#f3f5ef"),
        "drop": colors.HexColor("#bb5539"),
    }
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NorthlineTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=22, leading=26, textColor=palette["forest"], alignment=0,
        spaceAfter=3,
    )
    eyebrow_style = ParagraphStyle(
        "NorthlineEyebrow", parent=styles["Normal"], fontName="Helvetica-Bold",
        fontSize=8, leading=11, textColor=palette["green"], spaceAfter=5,
    )
    meta_style = ParagraphStyle(
        "NorthlineMeta", parent=styles["Normal"], fontName="Helvetica",
        fontSize=8, leading=11, textColor=palette["muted"],
    )
    section_style = ParagraphStyle(
        "NorthlineSection", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=12, leading=15, textColor=palette["forest"], spaceBefore=14,
        spaceAfter=6,
    )
    summary_style = ParagraphStyle(
        "NorthlineSummary", parent=styles["Normal"], fontName="Helvetica",
        fontSize=8, leading=11, textColor=palette["muted"],
    )
    header_style = ParagraphStyle(
        "NorthlineTableHeader", parent=styles["Normal"], fontName="Helvetica-Bold",
        fontSize=7, leading=9, textColor=colors.white,
    )
    cell_style = ParagraphStyle(
        "NorthlineTableCell", parent=styles["Normal"], fontName="Helvetica",
        fontSize=7, leading=9, textColor=palette["forest"],
    )
    report_style = ParagraphStyle(
        "NorthlineReport", parent=styles["Code"], fontName="Courier",
        fontSize=6.5, leading=8, textColor=palette["forest"],
    )

    def report_value(pattern, fallback="Not reported"):
        match = re.search(pattern, payload.report, re.IGNORECASE)
        return match.group(1) if match else fallback

    metric_values = [
        ("Packets inspected", report_value(r"Total Packets\s*:\s*([\d,]+)")),
        ("Tracked flows", f"{len(payload.flows):,}"),
        ("Classified flows", report_value(r"Classified\s*:\s*([\d,]+)")),
        ("Forwarded", report_value(r"Forwarded\s*:\s*([\d,]+)")),
        ("Dropped", report_value(r"Dropped(?:/Blocked)?\s*:\s*([\d,]+)")),
        ("Processing rate", report_value(r"packets_per_second=([\d.]+)") + " packets/sec"),
    ]

    def metric_card(label, value):
        return Paragraph(
            f'<font size="7" color="{palette["muted"].hexval()}">{escape(label.upper())}</font>'
            f'<br/><font size="14" color="{palette["forest"].hexval()}"><b>{escape(value)}</b></font>',
            summary_style,
        )

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=landscape(A4), rightMargin=14 * mm, leftMargin=14 * mm,
        topMargin=17 * mm, bottomMargin=15 * mm,
        title="Northline Traffic Inspection Notes",
        author="Northline Networks",
    )
    story = [
        Paragraph("NORTHLINE NETWORK SYSTEMS / TRAFFIC INTELLIGENCE", eyebrow_style),
        Paragraph("Inspection notes", title_style),
        Paragraph(
            f"Capture: {escape(payload.capture_name)} &nbsp;&nbsp; / &nbsp;&nbsp; "
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            meta_style,
        ),
        Spacer(1, 10),
    ]

    summary_data = [
        [metric_card(label, value) for label, value in metric_values[:3]],
        [metric_card(label, value) for label, value in metric_values[3:]],
    ]
    summary_table = Table(summary_data, colWidths=[document.width / 3] * 3)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), palette["paper"]),
        ("BOX", (0, 0), (-1, -1), 0.5, palette["line"]),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, palette["line"]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.extend([summary_table, Paragraph("Flow ledger", section_style)])

    flow_data = [[
        Paragraph(label, header_style)
        for label in ("Source", "Destination", "Protocol", "Application", "Domain", "Outcome", "Packets", "Bytes")
    ]]
    for flow in payload.flows:
        outcome_style = ParagraphStyle(
            "FlowOutcome", parent=cell_style,
            textColor=palette["drop"] if flow.action == "DROP" else palette["green"],
        )
        flow_data.append([
            Paragraph(escape(flow.source), cell_style),
            Paragraph(escape(flow.destination), cell_style),
            Paragraph(escape(flow.protocol), cell_style),
            Paragraph(escape(flow.application), cell_style),
            Paragraph(escape(flow.domain or "No host metadata"), cell_style),
            Paragraph(escape(flow.action), outcome_style),
            Paragraph(f"{flow.packets:,}", cell_style),
            Paragraph(f"{flow.bytes:,}", cell_style),
        ])
    if not payload.flows:
        flow_data.append([Paragraph("No flow records were reported.", cell_style)] + [""] * 7)

    flow_table = LongTable(
        flow_data,
        colWidths=[118, 118, 48, 92, 170, 58, 65, document.width - 669],
        repeatRows=1,
        hAlign="LEFT",
    )
    flow_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), palette["forest"]),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, palette["paper"]]),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, palette["green"]),
        ("LINEBELOW", (0, 1), (-1, -1), 0.35, palette["line"]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(flow_table)

    report_translation = str.maketrans({
        "╔": "+", "╗": "+", "╚": "+", "╝": "+", "╠": "+", "╣": "+",
        "╦": "+", "╩": "+", "═": "-", "║": "|", "┌": "+", "┐": "+",
        "└": "+", "┘": "+", "─": "-", "│": "|", "├": "+", "┤": "+",
        "┬": "+", "┴": "+", "┼": "+", "×": "x",
    })
    safe_report = payload.report.translate(report_translation).encode("ascii", "replace").decode("ascii")
    story.extend([
        Spacer(1, 8),
        Paragraph("Full engine output", section_style),
        Preformatted(safe_report, report_style),
    ])

    def draw_page(canvas, doc):
        canvas.saveState()
        page_width, _ = landscape(A4)
        canvas.setStrokeColor(palette["line"])
        canvas.line(14 * mm, 11 * mm, page_width - 14 * mm, 11 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(palette["muted"])
        canvas.drawString(14 * mm, 7 * mm, "NORTHLINE / DPI INSPECTION NOTES")
        canvas.drawRightString(page_width - 14 * mm, 7 * mm, f"PAGE {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", payload.capture_name).strip(".-") or "capture"
    return Response(
        content=buffer.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}-dpi-notes.pdf"'},
    )


@app.post("/analyze")
async def analyze(file: UploadFile = File(...)):
    # Basic validation — reject anything that isn't a real pcap
    header = await file.read(4)
    if header != b"\xd4\xc3\xb2\xa1" and header != b"\xa1\xb2\xc3\xd4":
        raise HTTPException(400, "Not a valid PCAP file")
    await file.seek(0)

    contents = await file.read()
    if len(contents) > MAX_SIZE_MB * 1024 * 1024:
        raise HTTPException(413, f"File exceeds {MAX_SIZE_MB}MB limit")

    job_id = str(uuid.uuid4())
    in_path = UPLOAD_DIR / f"{job_id}_in.pcap"
    out_path = UPLOAD_DIR / f"{job_id}_out.pcap"
    in_path.write_bytes(contents)

    try:
        result = subprocess.run(
            ["./dpi_engine", str(in_path), str(out_path)],
            capture_output=True, text=True, timeout=15
        )
    finally:
        in_path.unlink(missing_ok=True)
        out_path.unlink(missing_ok=True)

    return JSONResponse({"report": result.stdout or result.stderr})

@app.post("/analyze-sample")
def analyze_sample():
    result = subprocess.run(
        ["./dpi_engine", "test_dpi.pcap", "/tmp/sample_out.pcap"],
        capture_output=True, text=True, timeout=15
    )
    return JSONResponse({"report": result.stdout or result.stderr})
