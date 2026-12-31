from __future__ import annotations

import functools
import importlib
import inspect
import ipaddress
import logging
import os
import signal
import socket
import struct
import sys
from collections.abc import Callable
from typing import Any
from typing import cast
from typing import TextIO
from typing import TypeVar

import psutil

TRet = TypeVar('TRet')
T = TypeVar('T')


def crawl_process_tree(pid: int) -> list[dict[str, str | int]]:
    """ Takes a process and returns all process ancestry until the ppid is 0

    :param int pid: child process ID
    :return: yields dicts with pid, cmdline and username navigating up the tree
    """
    result: list[dict[str, str | int]] = []
    while True:
        if pid == 0:
            break
        proc = psutil.Process(pid)
        result.append(
            {
                'pid': proc.pid,
                'cmdline': ' '.join(proc.cmdline()).strip(),
                'username': proc.username(),
            },
        )
        pid = proc.ppid()
    return result


def smart_open(filename: str | None = None, mode: str = 'r') -> TextIO:
    """ File OR stdout open

    :param str filename: filename
    :param str mode: file opening mode
    :return: file handle object
    """
    if filename and filename != '-':
        return cast(TextIO, open(filename, mode))
    else:
        return sys.stdout


def find_subclass(module_path: str | list[str], base_class: type[T]) -> type[T]:
    """ Get child class from module

    :param Union[str, List[str]] module_path: module path or list of paths in dot-notation
    :param Type base_class: class the child class inherits from
    :return: imported child class
    :raise ImportError: module path not valid
    :raise StopIteration: no class found
    """
    if isinstance(module_path, str):
        module_path = [module_path]
    errors = ''
    module = None
    for path in module_path:
        try:
            module = importlib.import_module(path)
            break
        except ImportError as e:
            errors += '\n' + str(e)
    if module is None:
        raise ImportError(
            'Unable to load any module from {}: {}'
            .format(module_path, errors),
        )
    return next(
        obj for _, obj in inspect.getmembers(module)
        if inspect.isclass(obj)
        and issubclass(obj, base_class)
        and obj != base_class
    )


def ip_to_int(network: str) -> int:
    """ Takes an IP and returns the unsigned integer encoding of the address

    :param str network: ip address
    :return: unsigned integer encoding
    """
    return struct.unpack('=L', socket.inet_aton(network))[0]


def int_to_ip(encoded_ip: int) -> str:
    """ Takes IP in integer representation and makes it human readable

    :param int encoded_ip: integer encoded IP
    :return: dot-notation IP
    """
    return socket.inet_ntoa(struct.pack('<L', encoded_ip))


def netmask_to_prefixlen(netmask: str) -> int:
    """ Takes an IP netmask and returns the corresponding prefix length

    :param str netmask: IP netmask (e.g. 255.255.0.0)
    :return: prefix length
    """
    return ipaddress.ip_network(f'0.0.0.0/{netmask}').prefixlen


def resolve_domain(domain: str) -> list[str]:
    """ Resolve domain name. Never raises errors.

    :param str domain: domain name
    :return: list of IPs
    """
    try:
        _, _, ips = socket.gethostbyname_ex(domain)
        return ips
    except Exception as e:
        logging.warning(f'Failed resolving {domain}: {e}')
    return []


def never_crash(func: Callable[..., TRet]) -> Callable[..., TRet]:
    """ Decorator for Thread targets which ensures the thread keeps
    running by catching any exception.
    """
    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> TRet:
        while True:
            try:
                return func(*args, **kwargs)
            except Exception as e:
                logging.error(f'Error executing {func.__name__}: {e}')
    return wrapper


def get_network_namespace(pid: int | None = None) -> int | None:
    """ Get network namespace identifier

    :param int pid: process ID (if not provided selects calling process)
    :return: network namespace inum
    """
    try:
        ns_link = str(os.readlink(f'/proc/{pid or "self"}/ns/net'))
        # format will be "net:[<inum>]"
        return int(ns_link.strip()[5:-1])
    except Exception:
        return None


def self_restart() -> None:
    """ Causes pidtree-bcc to restart itself """
    os.kill(os.getpid(), signal.SIGHUP)


def round_nearest_multiple(value: int, factor: int, headroom: int = 0) -> int:
    """ Round value to nearest multiple given a factor

    :param int value: starting value
    :param int factor: factor to use in finding multiple
    :param int headroom: ensure this much difference between value and result
    :return: rounded value
    """
    return factor * ((value + headroom) // factor + 1)


class StopFlagWrapper:
    def __init__(self) -> None:
        self.do_stop = False

    def stop(self) -> None:
        self.do_stop = True
