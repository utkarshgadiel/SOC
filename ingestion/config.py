"""Configuration constants for the ingestion layer."""

from pathlib import Path


DEFAULT_OUTPUT_DIR = Path("output")
SUPPORTED_SUFFIX = ".csv"
DATASET_NAME = "cicids2017_network_flows"
EVENT_KIND = "network_flow"
EVENT_CATEGORY = "network_traffic"
DEFAULT_INDEX_PREFIX = "gadiel-network-flows"
DEFAULT_TOPIC = "normalized-network-flows"
