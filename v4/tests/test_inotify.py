import struct

import pytest

from forace_v4.inotify import (
    IN_ATTRIB, IN_CLOSE_WRITE, IN_Q_OVERFLOW, IN_ISDIR,
    parse_events,
)


HEADER = struct.Struct("iIII")


def event_bytes(wd, mask, cookie=0, name=""):
    encoded = name.encode()
    padded = encoded + (b"\0" if encoded else b"")
    return HEADER.pack(wd, mask, cookie, len(padded)) + padded


def test_parse_named_file_event():
    events = parse_events(event_bytes(4, IN_CLOSE_WRITE, 9, "audit.log"), observed_at=12.5)
    assert len(events) == 1
    assert events[0].wd == 4
    assert events[0].name == "audit.log"
    assert events[0].cookie == 9
    assert events[0].event_class == "close_write"
    assert events[0].observed_at == 12.5


def test_parse_overflow_event():
    events = parse_events(event_bytes(-1, IN_Q_OVERFLOW), observed_at=3.0)
    assert events[0].overflow
    assert events[0].event_class == "other"


def test_parse_attrib_event_class():
    event = parse_events(event_bytes(2, IN_ATTRIB | IN_ISDIR, name="conf"), observed_at=1)[0]
    assert event.event_class == "attrib"


def test_truncated_header_is_rejected():
    with pytest.raises(ValueError, match="header"):
        parse_events(b"bad")


def test_truncated_name_is_rejected():
    with pytest.raises(ValueError, match="name"):
        parse_events(HEADER.pack(1, IN_ATTRIB, 0, 8) + b"x")


def test_linux_collector_observes_file_creation(tmp_path):
    import platform
    import time

    if platform.system() != "Linux":
        pytest.skip("inotify is Linux-only")
    from forace_v4.inotify import IN_CREATE, InotifyCollector

    with InotifyCollector(tmp_path) as collector:
        (tmp_path / "created.txt").write_text("evidence")
        deadline = time.monotonic() + 2.0
        events = []
        while time.monotonic() < deadline and not events:
            events.extend(collector.read(timeout=0.1))
        assert any(event.name == "created.txt" and event.mask & IN_CREATE for event in events)
