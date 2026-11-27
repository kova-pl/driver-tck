"""Deterministic protocol peers for the L1 TCK."""

from collections.abc import Callable
from dataclasses import dataclass

from .tcp_fault import Peer


@dataclass(frozen=True)
class Twin:
    twin_id: str
    description: str
    script: Callable[[Peer], None]
    supports_go_oracle: bool = True
    tls: bool = False
    starttls: bool = False
    bad_cert: bool = False
    reconnect: bool = False
    go_script: Callable[[Peer], None] | None = None

    def metadata(self):
        return {
            "twin_id": self.twin_id,
            "protocol": self.twin_id.split(".", 1)[0],
            "description": self.description,
            "supports_go_oracle": self.supports_go_oracle,
            "tls": self.tls,
        }
