from enum import Enum, StrEnum


class TargetType(Enum):
    DOMAIN = "domain"
    IP = "ip"
    IP_RANGE = "ip_range"
    ASN = "asn"
    URL = "url"
    BINARY = "binary"
    APK = "apk"


HOSTNAME_TARGET_TYPES = frozenset({TargetType.DOMAIN, TargetType.URL})
NETWORK_TARGET_TYPES = frozenset({TargetType.IP, TargetType.IP_RANGE, TargetType.ASN})
ARTIFACT_TARGET_TYPES = frozenset({TargetType.BINARY, TargetType.APK})


class EnrichmentKind(StrEnum):
    WHOIS = "whois"
    DNS = "dns"
    BGP = "bgp"
    INFOSTEALER = "infostealer"
    MOBILE_APPS = "mobile_apps"


ENRICHMENT_FAILED = "The lookup did not complete. Check the worker log."
