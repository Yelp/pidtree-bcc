from __future__ import annotations

import inspect
import socket
import time
import traceback
from collections import namedtuple
from collections.abc import Callable
from itertools import chain
from typing import Any

import psutil

from pidtree_bcc.filtering import NetFilter
from pidtree_bcc.filtering import port_range_mapper
from pidtree_bcc.probes import BPFProbe
from pidtree_bcc.utils import crawl_process_tree
from pidtree_bcc.utils import get_network_namespace
from pidtree_bcc.utils import int_to_ip
from pidtree_bcc.utils import ip_to_int
from pidtree_bcc.utils import never_crash


NetListenWrapper = namedtuple("NetListenWrapper", ("pid", "laddr", "port", "protocol"))


class NetListenProbe(BPFProbe):

    PROTO_MAP = {
        value: name.split("_")[1].lower()
        for name, value in inspect.getmembers(socket)
        if name.startswith("IPPROTO_")
    }
    CONFIG_DEFAULTS = {
        "ip_to_int": ip_to_int,
        "protocols": ["tcp"],
        "filters": [],
        "container_labels": [],
        "excludeports": [],
        "includeports": [],
        "snapshot_periodicity": False,
        "same_namespace_only": False,
        "exclude_random_bind": False,
    }
    SUPPORTED_PROTOCOLS = ("udp", "tcp")
    USES_DYNAMIC_FILTERS = True

    def build_probe_config(
        self,
        probe_config: dict[str, Any],
        hotswap_only: bool = False,
    ) -> dict[str, Any]:
        config = super().build_probe_config(probe_config)
        config["net_namespace"] = (
            get_network_namespace() if config["same_namespace_only"] else None
        )
        self.net_namespace = config["net_namespace"]
        self.port_filter: Callable[[int], bool]
        self.filtering = NetFilter(config["filters"])
        if config["includeports"]:
            includeports = set(map(int, config["includeports"]))
            self.port_filter = lambda port: port in includeports
        else:
            excludeports = set(
                chain.from_iterable(
                    port_range_mapper(p) if "-" in p else [int(p)]
                    for p in map(str, config["excludeports"])
                ),
            )
            self.port_filter = lambda port: port not in excludeports
        if not hotswap_only:
            self.log_tcp = "tcp" in config["protocols"]
            self.log_udp = "udp" in config["protocols"]
            if config["snapshot_periodicity"] and config["snapshot_periodicity"] > 0:
                self.SIDECARS.append(
                    (
                        self._snapshot_worker,
                        (config["snapshot_periodicity"],),
                    ),
                )
        return config

    def validate_config(self, config: dict[str, Any]) -> None:
        """Checks if config values are valid"""
        for proto in config.get("protocols", []):
            if proto not in self.SUPPORTED_PROTOCOLS:
                raise RuntimeError(
                    "{} is not among supported protocols {}".format(
                        proto,
                        self.SUPPORTED_PROTOCOLS,
                    ),
                )

    def enrich_event(self, event: Any) -> dict[str, Any]:
        """Parses network "listen event" and adds process tree data

        :param Any event: BPF event
        :return: event dictionary with process tree
        """
        error = ""
        try:
            proctree = crawl_process_tree(event.pid)
        except Exception:
            error = traceback.format_exc()
            proctree = []
        return self.enrich_container_name(
            event,
            {
                "pid": event.pid,
                "port": event.port,
                "proctree": proctree,
                "laddr": int_to_ip(event.laddr),
                "protocol": self.PROTO_MAP.get(event.protocol, "unknown"),
                "error": error,
            },
        )

    def _filter_net_namespace(self, pid: int) -> bool:
        """Check if network namespace for process is filtered

        :param int pid: process ID
        :return: True if filtered, False if not
        """
        if not self.net_namespace:
            return False
        net_ns = get_network_namespace(pid)
        return bool(net_ns and net_ns != self.net_namespace)

    @never_crash
    def _snapshot_worker(self, periodicity: int) -> None:
        """Handler function for snapshot thread.

        :param int periodicity: how many seconds to wait between snapshots
        """
        time.sleep(300)  # sleep 5 minutes to avoid "noisy" restarts
        while True:
            socket_stats = psutil.net_connections("inet4")
            for conn in socket_stats:
                if not conn.pid or not conn.laddr:
                    # filter out entries without associated PID or local address
                    continue
                if self.log_tcp and conn.status == "LISTEN":
                    protocol = socket.IPPROTO_TCP
                elif (
                    self.log_udp
                    and conn.status == "NONE"
                    and conn.type == socket.SOCK_DGRAM
                ):
                    protocol = socket.IPPROTO_UDP
                else:
                    protocol = None
                ip_addr = ip_to_int(conn.laddr.ip)
                if (
                    protocol
                    and not self.filtering.is_filtered(ip_addr, conn.laddr.port)
                    and self.port_filter(conn.laddr.port)
                    and not self._filter_net_namespace(conn.pid)
                ):
                    event = NetListenWrapper(
                        conn.pid,
                        ip_addr,
                        conn.laddr.port,
                        protocol,
                    )
                    self._process_events(None, event, None, False)
            time.sleep(periodicity)
