"""Which values FIRMAE_DOCKER_DB_HOST may have (docker-helper.py and the panel).
Standard library only: both also run where the rest of firmae/ does not."""

import ipaddress
import re

MAX_LENGTH = 253
_END = "(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
# The last label starts with a letter: "127.1" or "999.1.1.1" is a mistyped
# address, which the resolver would read in its own way, not a name.
_NAME_RE = re.compile(r"(?:[A-Za-z0-9]%s\.)*[A-Za-z]%s" % (_END, _END))


def is_db_host(value):
    """One IPv4 or IPv6 address (no brackets, no %zone) or one plain DNS name.
    Nothing else: libpq takes "/dir" for a socket directory and "a,b" for a list."""
    if not isinstance(value, str) or len(value) > MAX_LENGTH or "%" in value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(_NAME_RE.fullmatch(value))
