"""Use the same registry authorities as the Smart Route source list."""
from urllib.parse import urljoin, urlsplit

from managers.smartroute_manager import REGISTRY_SOURCES


def source_url(name):
    return next(entry["urls"][0] for entry in REGISTRY_SOURCES if entry["name"] == name)


STAT = urljoin(source_url("ripe-country-ru"), "/data/")
_db = urlsplit(source_url("rdap-inetnum"))
# The REST and RDAP services are siblings on the RIPE Database domain.
REST = _db._replace(netloc=_db.netloc.replace("rdap.", "rest.", 1), path="/").geturl()
ALLOWED = {urlsplit(url).netloc for url in (STAT, REST)}
GEO_URL, = (url for entry in REGISTRY_SOURCES if entry["name"] == "geoip-sapics-ru"
            for url in entry["urls"] if "geolite2-country" in url)
DELEGATED_URL = source_url("ripe-delegated")
FEEDS = frozenset((GEO_URL, DELEGATED_URL))
