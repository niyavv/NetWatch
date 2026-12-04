"""Safe, offline reading of PCAP / PCAPNG files.

The reader only ever *reads* from disk. It never opens a network socket, never
sends a packet and never calls Scapy's live-capture or send functions.

Safety measures for untrusted capture files:

* The file's magic number is checked before Scapy sees it, so arbitrary files
  are rejected early with a clear error.
* Configurable limits on file size and packet count bound memory use and time.
* Frames are streamed one at a time with ``PcapReader``, not loaded with
  ``rdpcap``.
* Exceptions raised while decoding an individual frame are contained by the
  parser; a frame-level failure never aborts the whole analysis.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.error import Scapy_Exception  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402

log = logging.getLogger(__name__)

# Magic numbers (first four bytes) of supported formats.
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "pcap",  # little-endian, microsecond
    b"\xa1\xb2\xc3\xd4": "pcap",  # big-endian, microsecond
    b"\x4d\x3c\xb2\xa1": "pcap",  # little-endian, nanosecond
    b"\xa1\xb2\x3c\x4d": "pcap",  # big-endian, nanosecond
    b"\x0a\x0d\x0d\x0a": "pcapng",  # Section Header Block
}

DEFAULT_MAX_FILE_BYTES = 2 * 1024**3  # 2 GiB
DEFAULT_MAX_PACKETS = 5_000_000


class CaptureError(Exception):
    """Raised when a capture file cannot be opened or is not a valid capture."""


@dataclass(frozen=True, slots=True)
class CaptureInfo:
    """Basic facts about a capture file established before parsing."""

    path: Path
    file_format: str
    size: int


def detect_format(path: Path) -> str:
    """Return ``'pcap'`` or ``'pcapng'`` from the file's magic number.

    Raises:
        CaptureError: if the file is missing, empty or not a capture file.
    """
    if not path.exists():
        raise CaptureError(f"File not found: {path}")
    if not path.is_file():
        raise CaptureError(f"Not a regular file: {path}")
    with path.open("rb") as handle:
        magic = handle.read(4)
    if len(magic) < 4:
        raise CaptureError(f"File too small to be a capture: {path}")
    fmt = _PCAP_MAGICS.get(magic)
    if fmt is None:
        raise CaptureError(
            f"Unrecognised file format (magic {magic.hex()}): {path}. Expected a PCAP or PCAPNG capture."
        )
    return fmt


def inspect_capture(path: str | Path, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> CaptureInfo:
    """Validate a capture file and return its format and size."""
    p = Path(path)
    fmt = detect_format(p)
    size = p.stat().st_size
    if size > max_file_bytes:
        raise CaptureError(f"Capture is {size:,} bytes, above the configured limit of {max_file_bytes:,} bytes.")
    return CaptureInfo(path=p, file_format=fmt, size=size)


@dataclass(slots=True)
class RawFrame:
    """A frame as read from disk, before metadata extraction."""

    index: int
    packet: Any  # scapy Packet; typed loosely because Scapy ships no stubs
    timestamp: float


def iter_frames(
    path: str | Path,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> Iterator[RawFrame]:
    """Stream frames from a capture file.

    Iteration stops after ``max_packets`` frames. A corrupt trailing record
    (common when a capture was cut short) ends iteration instead of raising.

    Raises:
        CaptureError: if the file cannot be opened as a capture.
    """
    info = inspect_capture(path, max_file_bytes=max_file_bytes)
    try:
        reader = PcapReader(str(info.path))
    except (Scapy_Exception, OSError, ValueError) as exc:
        raise CaptureError(f"Could not open capture {info.path}: {exc}") from exc

    index = 0
    try:
        while index < max_packets:
            try:
                pkt = reader.read_packet()
            except EOFError:
                break
            except (Scapy_Exception, ValueError, OSError, TypeError) as exc:
                log.warning("Stopped reading at frame %d: corrupt record (%s)", index, exc)
                break
            if pkt is None:
                break
            try:
                ts = float(pkt.time)
            except (TypeError, ValueError, AttributeError):
                ts = 0.0
            yield RawFrame(index=index, packet=pkt, timestamp=ts)
            index += 1
    finally:
        reader.close()
