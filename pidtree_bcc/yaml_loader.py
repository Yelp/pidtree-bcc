from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import sys
import tempfile
from functools import partial
from threading import Condition
from threading import Thread
from typing import Any
from typing import AnyStr
from typing import IO
from urllib import request

import yaml

from pidtree_bcc.utils import never_crash
from pidtree_bcc.utils import StopFlagWrapper


class FileIncludeLoader(yaml.SafeLoader):
    """Custom YAML loader which allows including data from separate files, e.g.:

    ```
    foo: !include some/other/file
    ```
    """

    REMOTE_FETCH_INTERVAL_SECONDS = 60 * 60
    REMOTE_FETCH_MAX_WAIT_SECONDS = 20

    remote_fetcher: Thread | None = None
    remote_fetcher_outdir: str | None = None
    remote_fetcher_fence: Condition | None = None
    remote_fetch_workload: dict[str, tuple[str, Condition]] = {}

    def __init__(
        self,
        stream: AnyStr | IO[Any],
        included_files: list[str],
        stop_flag: StopFlagWrapper | None = None,
    ) -> None:
        """Constructor

        :param Union[AnyStr, IO] stream: input data
        :param List[str] included_files: list reference to be filled with external files being loaded
        """
        super().__init__(stream)
        self.add_constructor("!include", self.include_file)
        self.included_files = included_files
        self.stop_flag = stop_flag

    def include_file(self, loader: yaml.Loader, node: yaml.ScalarNode) -> Any:
        """Constructs a yaml node from a separate file.

        :param yaml.Loader loader: YAML loader object
        :param yaml.Node node: parsed node
        :return: loaded node contents
        """
        name = loader.construct_scalar(node)
        filepath = (
            self.include_remote(name, self.stop_flag)
            if re.match(r"^https?://", name)
            else (
                os.path.join(os.path.dirname(loader.name), name)
                if not os.path.isabs(name)
                else name
            )
        )
        try:
            with open(filepath) as f:
                self.included_files.append(filepath)
                next_loader = partial(
                    FileIncludeLoader,
                    included_files=self.included_files,
                )
                return yaml.load(f, Loader=next_loader)  # type: ignore[arg-type]
        except OSError:
            _, value, traceback = sys.exc_info()
            raise yaml.YAMLError(value).with_traceback(traceback)

    @classmethod
    def include_remote(cls, url: str, stop_flag: StopFlagWrapper | None = None) -> str:
        """Load remote configuration data

        :param str url: resource url
        :return: local filepath where data is stored
        """
        if cls.remote_fetcher is None or not cls.remote_fetcher.is_alive():
            logging.info("Setting up remote configuration fetcher thread")
            fence = Condition()
            cls.remote_fetcher_fence = fence
            cls.remote_fetcher_outdir = tempfile.mkdtemp(prefix="pidtree-bcc-conf")
            fetcher = Thread(
                target=fetch_remote_configurations,
                args=(
                    cls.REMOTE_FETCH_INTERVAL_SECONDS,
                    fence,
                    cls.remote_fetch_workload,
                    stop_flag,
                ),
                daemon=True,
            )
            cls.remote_fetcher = fetcher
            fetcher.start()
        logging.info(f"Loading remote configuration from {url}")
        ready = Condition()
        url_sha = hashlib.sha256(url.encode()).hexdigest()
        assert (
            cls.remote_fetcher_outdir is not None
            and cls.remote_fetcher_fence is not None
        )
        output_path = os.path.join(cls.remote_fetcher_outdir, f"{url_sha}.yaml")
        cls.remote_fetch_workload[url] = (output_path, ready)
        with cls.remote_fetcher_fence:
            cls.remote_fetcher_fence.notify()
        with ready:
            if not ready.wait(timeout=cls.REMOTE_FETCH_MAX_WAIT_SECONDS):
                raise ValueError(f"Failed to load configuration at {url}")
        return output_path

    @classmethod
    def get_loader_instance(
        cls,
        stop_flag: StopFlagWrapper | None = None,
    ) -> tuple[partial[FileIncludeLoader], list[str]]:
        """Get loader and callback list of included files

        :param StopFlagWrapper stop_flag: signal for background threads to stop
        :return: loader and callback list of included files
        """
        included_files: list[str] = []
        return (
            partial(cls, included_files=included_files, stop_flag=stop_flag),
            included_files,
        )

    @classmethod
    def cleanup(cls) -> None:
        """Cleans eventual background configuration fetcher setup"""
        if cls.remote_fetcher_fence:
            with cls.remote_fetcher_fence:
                cls.remote_fetcher_fence.notify()
            if cls.remote_fetcher_outdir:
                shutil.rmtree(cls.remote_fetcher_outdir, ignore_errors=True)
        cls.remote_fetch_workload.clear()


@never_crash
def fetch_remote_configurations(
    interval: int,
    fence: Condition,
    workload: dict[str, tuple[str, Condition]],
    stop_flag: StopFlagWrapper | None = None,
) -> None:
    """Periodically sync to disc remote configurations

    :param int interval: seconds to wait between each check
    :param Condition fence: condition object to cause
    :param Dict[str, Tuple[str, Condition]] workload: set of resources to fetch (format: url -> (output_file, ready))
    :param StopFlagWrapper stop_flag: signal thread to stop
    """
    while not (stop_flag and stop_flag.do_stop):
        # list() prevents dict from changing during the loop
        for url, path_ready in list(workload.items()):
            output_path, ready = path_ready
            with ready:
                _fetch_remote_configuration_impl(url, output_path)
                ready.notify()
        with fence:
            fence.wait(timeout=interval)


def _fetch_remote_configuration_impl(url: str, output_path: str) -> None:
    """Downloads remote configuration to file, if changed
    compared to current output path.

    :param str url: remote config url
    :param str output_path: output file path
    """
    checksum = _md5sum(output_path) if os.path.exists(output_path) else ""
    if checksum and ".s3.amazonaws." in url:
        # special case for AWS S3, which can give us a checksum in the header
        req = request.Request(url=url, method="HEAD")
        with request.urlopen(req) as response:
            response_etag = response.headers.get("ETag").strip('"').lower()
        if response_etag == checksum:
            return
    # store data to different path and rename, so eventual replacement is atomic
    tmpfd, tmppath = tempfile.mkstemp()
    tmp = os.fdopen(tmpfd, "wb")
    with request.urlopen(url) as response:
        shutil.copyfileobj(response, tmp)
    tmp.close()
    if _md5sum(tmppath) != checksum:
        os.rename(tmppath, output_path)


def _md5sum(filepath: str) -> str:
    """Compute MD5 checksum for file

    :param str filepath: path to read data from
    :return: hex encoded checksum string
    """
    hash_md5 = hashlib.md5()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_md5.update(chunk)
    return hash_md5.hexdigest()
