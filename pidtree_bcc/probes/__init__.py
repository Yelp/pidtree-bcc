from __future__ import annotations

import inspect
import json
import logging
import os.path
import platform
import re
import time
from collections.abc import Callable
from collections.abc import Mapping
from datetime import datetime
from functools import lru_cache
from itertools import chain
from multiprocessing import SimpleQueue
from threading import Lock
from threading import Thread
from typing import Any

from bcc import __version__ as bccversion
from bcc import BPF
from jinja2 import Environment
from jinja2 import FileSystemLoader

from pidtree_bcc.config import enumerate_probe_configs
from pidtree_bcc.containers import ContainerEventType
from pidtree_bcc.containers import list_container_mnt_namespaces
from pidtree_bcc.containers import monitor_container_mnt_namespaces
from pidtree_bcc.filtering import generate_filters_from_dns
from pidtree_bcc.filtering import load_filters_into_map
from pidtree_bcc.filtering import load_intset_into_map
from pidtree_bcc.filtering import load_port_filters_into_map
from pidtree_bcc.filtering import NET_FILTER_MAX_PORT_RANGES
from pidtree_bcc.filtering import PortFilterMode
from pidtree_bcc.plugins import load_plugins
from pidtree_bcc.utils import find_subclass
from pidtree_bcc.utils import never_crash
from pidtree_bcc.utils import resolve_domain
from pidtree_bcc.utils import round_nearest_multiple


class BPFProbe:
    """Base class for defining BPF probes.

    Takes care of loading a BPF program and polling events.
    The BPF program can be either define in the `BPF_TEXT` class variable or
    in a Jinja template file (.j2) with the same basename of the module file.
    In either case the program text will be processed in Jinja templating.
    """

    # SIDECARS
    # List of (function, args) tuples to run in parallel with the probes as "sidecars"
    # No health monitoring is performed on these after launch so they are expect to be
    # stable or self-healing.

    # To be populated by `load_probes`
    EXTRA_PLUGIN_PATH: str | None = None

    # If set, it means that the probe implements network filtering with a BPF table
    # (not via Jinja-templated if statements)
    USES_DYNAMIC_FILTERS = False
    NET_FILTER_MAP_NAME = "net_filter_map"
    NET_FILTER_MAP_SIZE_MAX = 4 * 1024
    NET_FILTER_MAP_SIZE_SCALING = 512
    PORT_FILTER_MAP_NAME = "port_filter_map"
    MNTNS_FILTER_MAP_NAME = "mntns_filter_map"
    CONTAINER_BASELINE_INTERVAL = 30 * 60  # seconds
    DNS_POLLING_INTERVAL = 60 * 60  # seconds

    def __init__(
        self,
        output_queue: SimpleQueue[Any],
        probe_config: dict[str, Any] | None = None,
        lost_event_telemetry: int = -1,
        config_change_queue: SimpleQueue[Any] | None = None,
    ) -> None:
        """Constructor

        :param Queue output_queue: queue for event output
        :param dict probe_config: (optional) config passed as kwargs to BPF template
                                  all fields are passed to the template engine with the exception
                                  of "plugins". This behaviour can be overidden with the TEMPLATE_VARS
                                  class variable defining a list of config fields.
                                  It is possible for child class to define a CONFIG_DEFAULTS class
                                  variable containing default templating variables.
        :param int lost_event_telemetry: every how many messages emit the number of lost messages.
                                         Set to <= 0 to disable.
        :param SimpleQueue config_change_queue: queue for passing configuration changes
        """
        self.SIDECARS: list[tuple[Callable[..., None], tuple[Any, ...]]] = []
        probe_config = probe_config if probe_config else {}
        self.output_queue = output_queue
        self.validate_config(probe_config)
        module_src = inspect.getsourcefile(type(self))
        assert module_src is not None
        self.probe_name = os.path.basename(module_src).split(".")[0]
        self.plugins = load_plugins(
            probe_config.get("plugins", {}),
            self.probe_name,
            self.EXTRA_PLUGIN_PATH,
        )
        if not hasattr(self, "BPF_TEXT"):
            with open(re.sub(r"\.py$", ".j2", module_src)) as f:
                self.BPF_TEXT = f.read()
        template_config = self.build_probe_config(probe_config)
        jinja_env = Environment(loader=FileSystemLoader(os.path.dirname(module_src)))
        self.expanded_bpf_text = jinja_env.from_string(self.BPF_TEXT).render(
            **template_config,
        )
        self.lost_event_telemetry = lost_event_telemetry
        self.lost_event_timer = lost_event_telemetry
        self.lost_event_count = 0
        self.net_filter_mutex = Lock()
        if self.USES_DYNAMIC_FILTERS and config_change_queue:
            self.SIDECARS.append((self._poll_config_changes, (config_change_queue,)))
        self.container_labels_filter: list[str] = (
            template_config.get("container_labels") or []
        )
        if self.container_labels_filter:
            self.container_name_mapping: dict[int, str] = {}
            self.container_idns_mapping: dict[str, int] = {}
            self.SIDECARS.append((self._monitor_running_containers, tuple()))
        if self.USES_DYNAMIC_FILTERS and self.dns_filters:
            self.SIDECARS.append((self._poll_dns_changes, tuple()))

    def build_probe_config(
        self,
        probe_config: dict[str, Any],
        hotswap_only: bool = False,
    ) -> dict[str, Any]:
        """Load probe configuration values

        :param dict probe_config: probe configuration dictionary
        :param bool hotswap_only: only load values which can be modified at runtime
        :return: updated template configuration
        """
        template_config = (
            {**self.CONFIG_DEFAULTS, **probe_config}
            if hasattr(self, "CONFIG_DEFAULTS")
            else probe_config.copy()
        )
        if not hotswap_only:
            if hasattr(self, "TEMPLATE_VARS"):
                template_config = {k: template_config[k] for k in self.TEMPLATE_VARS}
            else:
                template_config.pop("plugins", None)
            template_config["PATCH_BUGGY_HEADERS"] = self._has_buggy_headers()
            template_config["BCC_VERSION"] = int(bccversion.split(".")[1])
        if self.USES_DYNAMIC_FILTERS:
            self.net_filters = template_config["filters"]
            self.dns_filters = set(template_config.get("dns_filters", []))
            self.global_filters = (
                (template_config["includeports"], PortFilterMode.include)
                if template_config.get("includeports")
                else (template_config.get("excludeports", []), PortFilterMode.exclude)
            )
            if not hotswap_only:
                template_config["NET_FILTER_MAP_NAME"] = self.NET_FILTER_MAP_NAME
                template_config["PORT_FILTER_MAP_NAME"] = self.PORT_FILTER_MAP_NAME
                template_config["NET_FILTER_MAX_PORT_RANGES"] = (
                    NET_FILTER_MAX_PORT_RANGES
                )
                template_config["NET_FILTER_MAP_SIZE"] = min(
                    self.NET_FILTER_MAP_SIZE_MAX,
                    round_nearest_multiple(
                        len(self.net_filters),
                        self.NET_FILTER_MAP_SIZE_SCALING,
                        headroom=128,
                    ),
                )
                template_config["MNTNS_FILTER_MAP_NAME"] = self.MNTNS_FILTER_MAP_NAME
        return template_config

    @lru_cache(maxsize=1)
    def _has_buggy_headers(self) -> bool:
        """At the time of writing, compiling eBPF on new kernels/OS is
        a bit buggy and we need to work around that:
        - https://github.com/iovisor/bcc/issues/3366
        - https://github.com/iovisor/bcc/issues/3993

        TODO: keep an eye on things, hopefully they eventually get properly patched
        """
        kernel_version = platform.uname().release
        kmajor, kminor = map(int, kernel_version.split(".", 2)[:2])
        _, bccminor, _ = map(int, bccversion.split("."))
        return (
            bccminor < 23
            and ((kmajor == 5 and kminor >= 15) or kmajor > 5)
            or bccminor < 37
            and ((kmajor == 6 and kminor > 12) or kmajor > 6)
        )

    def _process_events(
        self,
        cpu: Any,
        data: Any,
        size: Any,
        from_bpf: bool = True,
    ) -> None:
        """BPF event callback

        :param Any cpu: unused arg required for callback
        :param Any data: BPF raw event
        :param Any size: unused arg required for callback
        :param bool from_bpf: (optional, default=True) event generated by BPF code
        """
        event = self.bpf["events"].event(data) if from_bpf else data
        event = self.enrich_event(event)
        if not event:
            return
        self._add_event_metadata(event)
        for event_plugin in self.plugins:
            event = event_plugin.process(event)
        self.output_queue.put(json.dumps(event))

    def _add_event_metadata(self, event: dict[str, Any]) -> None:
        """Adds probe name and current ISO-format timestamp to event dictionary (in place)

        :param dict event: event dictionary
        """
        event["timestamp"] = datetime.utcnow().isoformat() + "Z"
        event["probe"] = self.probe_name

    def _lost_event_callback(self, lost_count: int) -> None:
        """Method to be used as callback to count lost events

        :param int lost_count: number of events lost
        """
        self.lost_event_count += lost_count

    def _poll_and_check_lost(self) -> None:
        """Simple wrapper method which outputs lost event telemetry while polling"""
        self.bpf.perf_buffer_poll()
        self.lost_event_timer -= 1
        if self.lost_event_timer == 0:
            self.lost_event_timer = self.lost_event_telemetry
            event = {"type": "lost_event_telemetry", "count": self.lost_event_count}
            self._add_event_metadata(event)
            self.output_queue.put(json.dumps(event))

    @never_crash
    def _poll_config_changes(self, config_queue: SimpleQueue[Any]) -> None:
        """Polls configuration changes from the dedicated queue and reloads filters when they happen

        :param SimpleQueue config_change_queue: queue for passing configuration changes
        """
        while True:
            config_data = config_queue.get()
            self.build_probe_config(config_data, hotswap_only=True)
            self.reload_filters()

    @never_crash
    def _poll_dns_changes(self) -> None:
        """Polls DNS checking if there were any resolution changes for DNS filters"""

        def __poller() -> set[str]:
            return set(chain.from_iterable(map(resolve_domain, self.dns_filters)))

        baseline = __poller()
        while True:
            time.sleep(self.DNS_POLLING_INTERVAL)
            current = __poller()
            if current != baseline:
                self.reload_filters()
                baseline = current

    @never_crash
    def _monitor_running_containers(self) -> None:
        """Polls running containers, filtering by label to keep mntns filtering map updated"""
        last_baseline = time.time()
        self._running_containers_baseline()
        logging.info(
            f"Done initial scanning for containers to attach to (found: {len(self.container_name_mapping)})",
        )
        for mntns_info in monitor_container_mnt_namespaces(
            self.container_labels_filter,
        ):
            if (now := time.time()) - last_baseline > self.CONTAINER_BASELINE_INTERVAL:
                self._running_containers_baseline()
                last_baseline = now
                continue
            if mntns_info.event_type == ContainerEventType.stop:
                if ns_id := self.container_idns_mapping.pop(
                    mntns_info.container_id,
                    None,
                ):
                    load_intset_into_map(
                        {ns_id},
                        self.bpf[self.MNTNS_FILTER_MAP_NAME],
                        delete=True,
                    )
                    self.container_name_mapping.pop(ns_id, None)
                continue
            logging.info(f"Attaching to container: {mntns_info.container_name}")
            load_intset_into_map(
                {mntns_info.ns_id},
                self.bpf[self.MNTNS_FILTER_MAP_NAME],
            )
            self.container_name_mapping[mntns_info.ns_id] = mntns_info.container_name
            self.container_idns_mapping[mntns_info.container_id] = mntns_info.ns_id

    def _running_containers_baseline(self) -> None:
        """Create baseline for monitored containers"""
        ns_infos = list_container_mnt_namespaces(self.container_labels_filter)
        load_intset_into_map(
            {mntns_info.ns_id for mntns_info in ns_infos},
            self.bpf[self.MNTNS_FILTER_MAP_NAME],
            do_diff=True,
        )
        self.container_name_mapping.update(
            {mntns_info.ns_id: mntns_info.container_name for mntns_info in ns_infos},
        )
        self.container_idns_mapping.update(
            {mntns_info.container_id: mntns_info.ns_id for mntns_info in ns_infos},
        )

    def reload_filters(self, is_init: bool = False) -> None:
        """Load filters

        :param bool is_init: Indicate this is the first time loading
        """
        with self.net_filter_mutex:
            logging.info(
                "[{}] {}oading filters into BPF maps".format(
                    self.probe_name,
                    "L" if is_init else "Rel",
                ),
            )
            all_filters = self.net_filters + generate_filters_from_dns(self.dns_filters)
            load_filters_into_map(
                all_filters,
                self.bpf[self.NET_FILTER_MAP_NAME],
                not is_init,
            )
            load_port_filters_into_map(
                *self.global_filters,
                self.bpf[self.PORT_FILTER_MAP_NAME],
                not is_init,
            )

    def start_polling(self) -> None:
        """Start infinite loop polling BPF events"""
        self.bpf = BPF(
            text=self.expanded_bpf_text,
            cflags=(
                (["-Wno-macro-redefined"] if self._has_buggy_headers() else [])
                + (
                    # https://github.com/iovisor/bcc/pull/5487
                    ["-fms-extensions", "-Wno-microsoft-anon-tag"]
                    if int(platform.uname().release.split(".", 1)[0]) > 6
                    else []
                )
            ),
        )
        for func, args in self.SIDECARS:
            Thread(target=func, args=args, daemon=True).start()
        if self.lost_event_telemetry > 0:
            extra_args = {"lost_cb": self._lost_event_callback}
            poll_func = self._poll_and_check_lost
        else:
            extra_args = {}
            poll_func = self.bpf.perf_buffer_poll
        if self.USES_DYNAMIC_FILTERS:
            self.reload_filters(is_init=True)
        self.bpf["events"].open_perf_buffer(self._process_events, **extra_args)
        while True:
            poll_func()

    def enrich_container_name(
        self,
        event: Any,
        formatted_event: dict[str, Any],
    ) -> dict[str, Any]:
        """Updates in place event dict with name of container related to the event"""
        if self.container_labels_filter:
            formatted_event["container_name"] = self.container_name_mapping.get(
                event.mntns_id,
                "",
            )
        return formatted_event

    def enrich_event(self, event: Any) -> dict[str, Any]:
        """Transform raw BPF event data into dictionary,
        possibly adding more interesting data to it.

        :param Any event: BPF event data
        """
        raise NotImplementedError

    def validate_config(self, config: dict[str, Any]) -> None:
        """Overridable method to implement config validation.
        Should raise exceptions on errors.

        :param dict config: probe configuration
        """
        pass


def load_probes(
    output_queue: SimpleQueue[Any],
    extra_probe_path: str | None = None,
    extra_plugin_path: str | None = None,
    lost_event_telemetry: int = -1,
) -> Mapping[str, BPFProbe]:
    """Find and load probe classes

    :param dict config: pidtree-bcc configuration
    :param Queue output_queue: queue for event output
    :param str extra_probe_path: (optional) additional package path where to look for probes
    :param str extra_probe_path: (optional) additional package path where to look for plugins
    :param int lost_event_telemetry: (optional) every how many messages emit the number of lost messages.
    :return: dictionary mapping probe name to its instance
    """
    BPFProbe.EXTRA_PLUGIN_PATH = extra_plugin_path
    packages = [p for p in (__package__, extra_probe_path) if p]
    return {
        probe_name: find_subclass(
            [f"{p}.{probe_name}" for p in packages],
            BPFProbe,
        )(output_queue, probe_config, lost_event_telemetry, conf_change_queue)
        for probe_name, probe_config, conf_change_queue in enumerate_probe_configs()
        if not probe_name.startswith("_")
    }
