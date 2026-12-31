from __future__ import annotations

import argparse
import logging
import os
import select
import signal
import sys
import time
from collections.abc import Callable
from functools import partial
from multiprocessing import Process
from multiprocessing import set_start_method
from multiprocessing import SimpleQueue
from threading import Thread
from typing import Any
from typing import TextIO
from typing import TypeVar

from staticconf.config import ConfigurationWatcher

from pidtree_bcc import __version__
from pidtree_bcc.config import setup_config
from pidtree_bcc.probes import load_probes
from pidtree_bcc.utils import self_restart
from pidtree_bcc.utils import smart_open
from pidtree_bcc.utils import StopFlagWrapper
from pidtree_bcc.yaml_loader import FileIncludeLoader


EXIT_CODE = 0
MAX_RESTARTS = 100
HEALTH_CHECK_PERIOD_DEFAULT = 60  # seconds
HANDLED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
TRet = TypeVar("TRet")


class RestartSignal(BaseException):
    pass


def parse_args() -> argparse.Namespace:
    """Parses command line arguments"""
    program_name = "pidtree-bcc"
    parser = argparse.ArgumentParser(
        program_name,
        description="eBPF tool for logging process ancestry of network events",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        help="YAML file containing probe configurations",
    )
    parser.add_argument(
        "-p",
        "--print-and-quit",
        action="store_true",
        default=False,
        help="Just print the eBPF program(s) to be compiled and quit",
    )
    parser.add_argument(
        "-f",
        "--output_file",
        type=str,
        default="-",
        help="File to output to (default is STDOUT, denoted by -)",
    )
    parser.add_argument(
        "-w",
        "--watch-config",
        action="store_true",
        default=False,
        help=(
            "Enable configuration file watch and hot-swapping for probe network filters."
            "When a non-hot-swappable setting is changed, pidtree-bcc will restart itself."
        ),
    )
    parser.add_argument(
        "--health-check-period",
        type=int,
        default=HEALTH_CHECK_PERIOD_DEFAULT,
        help="Controls how often the watchdog thread performs health and configuration checks (in seconds)",
    )
    parser.add_argument(
        "--lost-event-telemetry",
        type=int,
        default=-1,
        metavar="NEVENTS",
        help=(
            "If set and greater than 0, output telemetry every NEVENTS about the number "
            "of events dropped due to the kernel -> userland communication channel filling up"
        ),
    )
    parser.add_argument(
        "--extra-probe-path",
        type=str,
        help="Extra dot-notation package path where to look for probes to load",
    )
    parser.add_argument(
        "--extra-plugin-path",
        type=str,
        help="Extra dot-notation package path where to look for plugins to load",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"{program_name} {__version__}",
    )
    args = parser.parse_args()
    if args.config is not None and not os.path.exists(args.config):
        sys.stderr.write("--config file does not exist\n")
    return args


def termination_handler(probe_workers: list[Process], signum: int, frame: Any) -> None:
    """Generic termination signal handler

    :param List[Process] probe_workers: list of probe processes
    :param int signum: signal integer code
    :param Any frame: signal stack frame
    """
    msg_info = (
        ("restart", "restarting")
        if signum == signal.SIGHUP
        else ("termination", "exiting")
    )
    logging.warning("Caught {} signal, shutting off probes and {}".format(*msg_info))
    for worker in probe_workers:
        worker.terminate()
    if signum == signal.SIGHUP:
        raise RestartSignal()
    sys.exit(EXIT_CODE)


def deregister_signals(func: Callable[..., TRet]) -> Callable[..., TRet]:
    """De-register signal handlers before invoking function

    :param Callable func: function to wrap
    :return: wrapped function
    """

    def helper(*args: Any, **kwargs: Any) -> TRet:
        for s in HANDLED_SIGNALS:
            signal.signal(s, signal.SIG_DFL)
        return func(*args, **kwargs)

    return helper


def health_and_config_watchdog(
    probe_workers: list[Process],
    output_fh: TextIO,
    stop_flag: StopFlagWrapper,
    config_watcher: ConfigurationWatcher | None = None,
    check_period: int = HEALTH_CHECK_PERIOD_DEFAULT,
) -> None:
    """Check that probe processes are alive, output file is writable and monitor configuration changes

    :param List[Process] probe_workers: list of probe processes
    :param TextIO output_fh: Output file handle
    :param ConfigurationWatcher config_watcher: Watcher for monitoring configuration changes
    :param int check_period: how often the checks are run (in seconds)
    """
    global EXIT_CODE
    fs_poller = select.poll()
    fs_poller.register(output_fh, select.POLLERR)
    while True:
        time.sleep(check_period)
        if stop_flag.do_stop:
            break
        bad_fds = fs_poller.poll(0)
        if not all(worker.is_alive() for worker in probe_workers) or bad_fds:
            EXIT_CODE = 1
            msg = "Broken output file" if bad_fds else "Probe terminated unexpectedly"
            logging.error(f"{msg}, exiting")
            os.kill(os.getpid(), signal.SIGTERM)
            break
        if config_watcher:
            try:
                config_watcher.reload_if_changed()
            except Exception as e:
                logging.warning(
                    f"Issue encountered in checking config changes, restarting: {e}",
                )
                self_restart()


def main(args: argparse.Namespace) -> None:
    global EXIT_CODE
    probe_workers: list[Process] = []
    stop_wrapper = StopFlagWrapper()
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )
    curried_handler = partial(termination_handler, probe_workers)
    for s in HANDLED_SIGNALS:
        signal.signal(s, curried_handler)
    config_watcher = setup_config(
        args.config,
        watch_config=args.watch_config,
        min_watch_interval=args.health_check_period,
        stop_flag=stop_wrapper,
    )
    out = smart_open(args.output_file, mode="w")
    output_queue: SimpleQueue[Any] = SimpleQueue()
    probes = load_probes(
        output_queue,
        args.extra_probe_path,
        args.extra_plugin_path,
        args.lost_event_telemetry,
    )
    logging.info("Loaded probes: {}".format(", ".join(probes)))
    if args.print_and_quit:
        for probe_name, probe in probes.items():
            print(f"----- {probe_name} -----")
            print(probe.expanded_bpf_text)
            print("\n")
        sys.exit(0)
    for probe in probes.values():
        probe_workers.append(Process(target=deregister_signals(probe.start_polling)))
        probe_workers[-1].start()
    watchdog_thread = Thread(
        target=health_and_config_watchdog,
        args=(
            probe_workers,
            out,
            stop_wrapper,
            config_watcher,
            args.health_check_period,
        ),
        daemon=True,
    )
    watchdog_thread.start()
    try:
        while True:
            print(output_queue.get(), file=out)
            out.flush()
    except RestartSignal:
        stop_wrapper.stop()
        FileIncludeLoader.cleanup()
        raise
    except Exception as e:
        # Terminate everything if something goes wrong
        EXIT_CODE = 1
        logging.error(f"Encountered unexpected error: {e}")
        for worker in probe_workers:
            worker.terminate()
    sys.exit(EXIT_CODE)


if __name__ == "__main__":
    restart_attempts = 0
    set_start_method("fork")  # ensures consistent behaviour in python >=3.14
    while restart_attempts < MAX_RESTARTS:
        try:
            main(parse_args())
            break
        except RestartSignal:
            restart_attempts += 1
            pass
