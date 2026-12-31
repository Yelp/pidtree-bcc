from __future__ import annotations

import logging
import pwd
from typing import Any

from pidtree_bcc.plugins import BasePlugin


class LoginuidMap(BasePlugin):
    """ Plugin for mapping PID to loginuid and username """

    PROBE_SUPPORT = ('tcp_connect', 'net_listen')
    NO_LOGINUID = 4294967295  # unsigned -1

    def __init__(self, args: dict[str, Any]):
        super().__init__(args)
        self.process = (  # type: ignore[method-assign]
            self._process_tl
            if args.get('top_level', False)
            else self._process_pt
        )

    def _process_tl(self, event: dict[str, Any]) -> dict[str, Any]:
        """ Adds loginuid info for the child process """
        loginuid, username = self._get_loginuid(event['pid'])
        if loginuid is not None:
            event['loginuid'] = loginuid
            event['loginname'] = username
        return event

    def _process_pt(self, event: dict[str, Any]) -> dict[str, Any]:
        """ Adds loginuid info to the process tree """
        for proc in event['proctree']:  # proctree is sorted from leaf to root
            if proc['pid'] == 1:
                break
            loginuid, username = self._get_loginuid(proc['pid'])
            if loginuid is not None:
                proc['loginuid'] = loginuid
                proc['loginname'] = username
        return event

    @staticmethod
    def _get_loginuid(pid: int) -> tuple[int | None, str | None]:
        """ Given a PID get loginuid and corresponding username

        :param int pid: process ID:
        :return: loginuid and username
        """
        try:
            with open(f'/proc/{pid}/loginuid') as f:
                loginuid = int(f.read().strip())
            if loginuid == LoginuidMap.NO_LOGINUID:
                return None, None
            return loginuid, pwd.getpwuid(loginuid).pw_name
        except Exception as e:
            logging.error(f'Error fetching loginuid: {e}')
        return None, None
