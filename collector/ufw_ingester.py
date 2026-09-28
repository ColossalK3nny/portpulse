import logging
import os
import re
import time
from datetime import datetime

from detector import classify_event, service_for_port


LOGGER = logging.getLogger("portpulse.ufw")
LOG_PATH = os.getenv("UFW_LOG_PATH", "/host/var/log/ufw.log")
SOURCE_NAME = os.getenv("UFW_SOURCE_NAME", "ufw")
POLL_SECONDS = float(os.getenv("UFW_POLL_SECONDS", "1.0"))
INITIAL_TAIL_BYTES = int(os.getenv("UFW_INITIAL_TAIL_BYTES", "1048576"))
BATCH_SIZE = int(os.getenv("UFW_BATCH_SIZE", "100"))

KEY_VALUE = re.compile(r"\b([A-Z]+)=([^\s]+)")
PREFIX = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)")
TCP_FLAGS = {"SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR"}


def parse_ufw_line(line, now=None):
    """Turn one UFW BLOCK log line into the shared event shape."""
    if "[UFW BLOCK]" not in line:
        return None

    fields = dict(KEY_VALUE.findall(line))
    source_ip = fields.get("SRC")
    protocol = fields.get("PROTO")
    if not source_ip or not protocol:
        return None

    now = now or datetime.now().astimezone()
    timestamp_match = PREFIX.match(line)
    observed_at = now
    if timestamp_match:
        parsed = datetime.strptime(
            f"{now.year} {timestamp_match.group('timestamp')}",
            "%Y %b %d %H:%M:%S",
        )
        observed_at = parsed.replace(tzinfo=now.tzinfo)
        if observed_at > now.replace(microsecond=0) and observed_at.month == 12:
            observed_at = observed_at.replace(year=now.year - 1)

    flags = [flag for flag in TCP_FLAGS if re.search(rf"\b{flag}\b", line)]
    destination_port = int(fields["DPT"]) if fields.get("DPT", "").isdigit() else None
    source_port = int(fields["SPT"]) if fields.get("SPT", "").isdigit() else None
    risk_score, bot_category, reasons = classify_event(
        source_kind="ufw",
        destination_port=destination_port,
        event_type="firewall_block",
        flags=flags,
    )

    return {
        "observed_at": observed_at,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol.upper()[:10],
        "event_type": "firewall_block",
        "service": service_for_port(destination_port),
        "action": "BLOCK",
        "target": fields.get("DST"),
        "raw_data": line[:4096],
        "interface": fields.get("IN"),
        "packet_flags": sorted(flags),
        "risk_score": risk_score,
        "bot_category": bot_category,
        "score_reasons": reasons,
    }


def file_identity(stat_result):
    return f"{stat_result.st_dev}:{stat_result.st_ino}"


def follow_log():
    # Keeping database I/O outside parse_ufw_line makes the parser easy to test.
    from db import get_ingestion_offset, insert_firewall_events

    missing_reported = False
    while True:
        try:
            stat_result = os.stat(LOG_PATH)
            identity = file_identity(stat_result)
            checkpoint = get_ingestion_offset(SOURCE_NAME)
            has_current_checkpoint = bool(
                checkpoint and checkpoint["file_identity"] == identity
            )
            if has_current_checkpoint:
                start = min(checkpoint["byte_offset"], stat_result.st_size)
            else:
                start = max(0, stat_result.st_size - INITIAL_TAIL_BYTES)

            with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as log_file:
                log_file.seek(start)
                # A tail offset may land in the middle of a line. A stored
                # checkpoint always points exactly after a committed line.
                if start and not has_current_checkpoint:
                    log_file.readline()
                LOGGER.info("following %s from byte %s", LOG_PATH, log_file.tell())
                missing_reported = False
                batch = []

                while True:
                    line = log_file.readline()
                    if line:
                        event = parse_ufw_line(line.rstrip())
                        if event:
                            batch.append(event)
                        if len(batch) >= BATCH_SIZE:
                            insert_firewall_events(
                                batch,
                                source_name=SOURCE_NAME,
                                file_identity=identity,
                                byte_offset=log_file.tell(),
                            )
                            batch = []
                        continue

                    if batch:
                        insert_firewall_events(
                            batch,
                            source_name=SOURCE_NAME,
                            file_identity=identity,
                            byte_offset=log_file.tell(),
                        )
                        batch = []

                    time.sleep(POLL_SECONDS)
                    current = os.stat(LOG_PATH)
                    if file_identity(current) != identity or current.st_size < log_file.tell():
                        LOGGER.info("UFW log rotated; reopening")
                        break
        except (FileNotFoundError, PermissionError) as error:
            if not missing_reported:
                LOGGER.warning("cannot read %s yet: %s", LOG_PATH, error)
                missing_reported = True
            time.sleep(10)
        except Exception:
            LOGGER.exception("UFW ingestion failed; retrying")
            time.sleep(5)


if __name__ == "__main__":
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    follow_log()
