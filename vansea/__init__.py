"""vansea - capture, analysis and control tooling for a VANSEA Home C2 robot vacuum.

Modules
-------
vansea.config    configuration + paths
vansea.capture   JSONL capture store
vansea.protocol  wire codecs (MQTT 3.1.1, Tuya frames/DPs, HTTP helpers)
vansea.catalog   turn raw captures into a named command catalog
vansea.transport send / replay commands over MQTT, HTTP or raw TCP
"""

__version__ = "0.1.0"
