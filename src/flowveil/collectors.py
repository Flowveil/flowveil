"""Collector contract and portable, read-only application inventory.

Collectors must describe visibility gaps. Runtime monitoring needs separately
authorized native integrations and is deliberately not simulated here.
"""

import os
import platform
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class Capability:
    name: str
    supported: bool
    detail: str


@dataclass(frozen=True)
class Application:
    name: str
    path: str
    kind: str


class Collector(Protocol):
    def capabilities(self) -> list[Capability]: ...
    def inventory(self) -> list[Application]: ...


class ApplicationInventoryCollector:
    """Filesystem inventory, not an app trust or signature verification tool."""

    def __init__(self, search_roots: list[Path] | None = None):
        self.system = platform.system()
        if search_roots is not None:
            self.search_roots = search_roots
        elif self.system == "Darwin":
            self.search_roots = [Path("/Applications"), Path("/System/Applications"),
                                 Path.home() / "Applications"]
        else:
            self.search_roots = [Path("/usr/share/applications"),
                                 Path.home() / ".local/share/applications"]

    def capabilities(self) -> list[Capability]:
        return [
            Capability("application.inventory", True, "Filesystem snapshot; may omit apps installed elsewhere"),
            Capability("network.monitor", False, "Requires a platform-specific, authorized collector"),
            Capability("file.monitor", False, "Requires a platform-specific, authorized collector"),
            Capability("application.permissions", False, "Not provided by filesystem inventory"),
        ]

    def inventory(self) -> list[Application]:
        entries: dict[str, Application] = {}
        suffix = ".app" if self.system == "Darwin" else ".desktop"
        for root in self.search_roots:
            if not root.is_dir():
                continue
            try:
                for item in root.iterdir():
                    if item.name.endswith(suffix) and (item.is_dir() if suffix == ".app" else item.is_file()):
                        resolved = os.path.abspath(item)
                        entries[resolved] = Application(item.stem, resolved, suffix[1:])
            except PermissionError:
                continue
        return sorted(entries.values(), key=lambda item: (item.name.lower(), item.path))


def scan_inventory(collector: Collector | None = None) -> dict:
    collector = collector or ApplicationInventoryCollector()
    return {"schema_version": "1.0", "type": "inventory", "platform": platform.system().lower(),
            "applications": [asdict(app) for app in collector.inventory()],
            "capabilities": [asdict(capability) for capability in collector.capabilities()],
            "warning": "Application presence does not imply trust, malware, or privacy risk."}
