from __future__ import annotations

from typing import Any, Mapping

from .base import ConnectorError, Credentials, EndpointCollector, QueryConnector, SIEMConnector
from .chronicle import ChronicleConnector
from .crowdstrike import CrowdStrikeConnector
from .elastic import ElasticConnector
from .sentinel import SentinelConnector
from .splunk import SplunkConnector

CONNECTORS: dict[str, type[QueryConnector]] = {
    connector.name: connector
    for connector in (CrowdStrikeConnector, SentinelConnector, SplunkConnector, ChronicleConnector, ElasticConnector)
}


def create_connector(name: str, config: Mapping[str, Any], credentials: Credentials) -> QueryConnector:
    try:
        connector = CONNECTORS[name]
    except KeyError:
        raise ConnectorError(f"unknown SIEM {name!r}; choose one of {', '.join(CONNECTORS)}") from None
    return connector(config.get(name) or {}, credentials)


__all__ = [
    "CONNECTORS",
    "ConnectorError",
    "EndpointCollector",
    "QueryConnector",
    "SIEMConnector",
    "create_connector",
]
