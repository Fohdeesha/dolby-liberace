"""The surface the carried-over modules expect.

`control.py`, `flash.py`, `provision.py` and the hub-side scripts came across
from the hand-driven tool unchanged, because they are proven and already
portable. They say ``from . import util``, so this module is that name: the
console and log functions live in `log`, the per-unit state in `state`, and
module-level ``__getattr__`` forwards anything else - notably ``VERBOSE``, which
has to be read from `log` rather than copied, or turning debug output on would
only turn it on for one of them.
"""
from .log import (add_listener, bind, debug, die, fail, human, info,  # noqa: F401
                  ok, open_log, set_combined, step, unbind, warn)
from .state import State  # noqa: F401
from . import log


def __getattr__(name):
    return getattr(log, name)
