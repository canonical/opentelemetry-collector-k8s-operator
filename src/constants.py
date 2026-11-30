"""Charm constants, for better testability."""

from typing import Final

SERVICE_NAME: Final[str] = "otelcol"
CUSTOM_COMPONENT_ID: Final[str] = "_custom"
RECV_CA_CERT_FOLDER_PATH: Final[str] = "/usr/local/share/ca-certificates/juju_receive-ca-cert"
SERVER_CA_CERT_PATH: Final[str] = (
    "/usr/local/share/ca-certificates/juju_receive-ca-cert/cos-ca.crt"
)
SERVER_CERT_PATH: Final[str] = "/etc/otelcol/otelcol-server-cert.crt"
SERVER_CERT_PRIVATE_KEY_PATH: Final[str] = "/etc/otelcol/otelcol-private-key.key"
CONFIG_PATH: Final[str] = "/etc/otelcol/config.yaml"
# Hash of the certs in the trust store; in the workload container so it is wiped with it.
CA_TRUST_STAMP_PATH: Final[str] = "/etc/otelcol/.ca-trust-hash"
# Stamp suffix while otelcol has not been restarted since the trust store was rebuilt.
CA_TRUST_RESTART_PENDING: Final[str] = "restart-pending"
METRICS_RULES_SRC_PATH: Final[str] = "src/prometheus_alert_rules"
METRICS_RULES_DEST_PATH: Final[str] = "prometheus_alert_rules"
LOKI_RULES_SRC_PATH: Final[str] = "src/loki_alert_rules"
LOKI_RULES_DEST_PATH: Final[str] = "loki_alert_rules"
DASHBOARDS_SRC_PATH: Final[str] = "src/grafana_dashboards"
DASHBOARDS_DEST_PATH: Final[str] = "grafana_dashboards"
FILE_STORAGE_DIRECTORY: Final[str] = "/otelcol"
# Certs received from relation data for client-like operations, e.g. scrape_configs are stored here. Certs received from `tls-certificates` and `certificate_transfer` interfaces are stored in the root CA store
CERTS_DIR: Final[str] = "/etc/otelcol/certs/"
EXTERNAL_CONFIG_SECRETS_DIR: Final[str] = "/etc/otelcol/external_config_secrets/"
INGRESS_IP_MATCHER: Final[str] = "ClientIP(`0.0.0.0/0`)"
INTERNAL_LOGS_FILTER_ID: Final[str] = "internal-telemetry-loop-breaker"
INTERNAL_TELEMETRY_SERVICE_NAME: Final[str] = "otelcol-internal"
NON_LOOPING_EXPORTER_PREFIXES: Final[tuple] = ("nop", "debug")
REMOTE_WRITE_MULTIPLE_WORKERS_COUNT: Final[int] = 5
# The memory_limiter's hard limit, as a percentage of the memory available to otelcol. The limiter
# only counts heap memory, so the rest is headroom for other memory the process needs.
# Ref: https://github.com/open-telemetry/opentelemetry-collector/tree/main/processor/memorylimiterprocessor
MEMORY_LIMITER_PERCENTAGE: Final[int] = 80
# Log attributes promoted to Loki stream labels by default. These cover the Juju topology and the
# labels the `v1.loki_push_api` log-forwarding layer sets on Pebble log targets. Labels a workload
# sets on its own log targets are not known here; add them with the `loki_extra_labels` config.
DEFAULT_LOKI_LABELS: Final[tuple] = (
    "container",
    "job",
    "filename",
    "juju_application",
    "juju_charm",
    "juju_model",
    "juju_model_uuid",
    "juju_unit",
    "snap_name",
    "path",
    "pebble_service",
)
