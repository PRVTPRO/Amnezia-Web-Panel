"""Strict validation of a protocol install port.

The port arrives from the HTTP API as free-form JSON (the UI sends a string,
external integrations may send a number) and ends up in shell commands,
``docker run -p`` mappings and generated VPN configs.  It is checked once at
the API boundary and re-checked by every consumer instead of trusting the
caller: a single missed check is a remote command execution as root.

Only a decimal integer in 1..65535 is accepted.  ``bool`` is rejected even
though it is an ``int`` in Python, and strings are never stripped: a value
with a space or a newline must not turn into a valid port.
"""

import re

MIN_PORT = 1
MAX_PORT = 65535
ERROR_TEXT = 'Port must be an integer from 1 to 65535'

_PORT_RE = re.compile(r'[0-9]{1,5}')


class InvalidPortError(ValueError):
    """The value is not a usable TCP/UDP port.

    The message is fixed and never echoes the rejected value: it may be a
    shell payload, and it must not reach a log, an operation journal or the
    API response.
    """


def validate_port(value):
    """Return the port as an int in 1..65535 or raise InvalidPortError."""
    if isinstance(value, bool):
        raise InvalidPortError(ERROR_TEXT)
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and _PORT_RE.fullmatch(value):
        # Length is bounded by the regex, so a huge string never reaches int().
        number = int(value, 10)
    else:
        raise InvalidPortError(ERROR_TEXT)
    if not MIN_PORT <= number <= MAX_PORT:
        raise InvalidPortError(ERROR_TEXT)
    return number


def canonical_port(value):
    """Return the canonical decimal string (leading zeros dropped)."""
    return str(validate_port(value))
