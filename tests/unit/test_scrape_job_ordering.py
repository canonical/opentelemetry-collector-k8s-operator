# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.
"""Feature: scrape jobs are rendered in a deterministic order.

Scrape jobs arrive over `metrics-endpoint` relations, and neither the providers nor the
`prometheus_scrape` lib guarantee their order. Since otelcol is restarted whenever the hash
of its config changes, the same set of scrape jobs must always render the same config,
regardless of the order in which they are delivered.
"""

import itertools
import json
from typing import Tuple

from ops.testing import Model, Relation, State

from src.constants import CONFIG_PATH, SERVICE_NAME

# Scenario generates a random model per State, which would leak into the rendered config
MODEL = Model("test", uuid="20ce8299-3634-4bef-8bd8-5ace6c8816b4")

SCRAPE_METADATA = json.dumps(
    {
        "model": MODEL.name,
        "model_uuid": MODEL.uuid,
        "application": "mimir",
        "charm_name": "mimir-coordinator-k8s",
    }
)

SCRAPE_JOBS = [
    {
        "job_name": f"worker-{name}",
        "metrics_path": "/metrics",
        "static_configs": [{"targets": [f"mimir-{name}.example.com:8080"]}],
    }
    for name in ("read", "write", "backend")
]

SEND_REMOTE_WRITE = Relation(
    "send-remote-write",
    interface="prometheus_remote_write",
    remote_units_data={0: {"remote_write": '{"url": "http://fqdn-0:9090/api/v1/write"}'}},
)


def _rendered_config(ctx, otelcol_container, relation: Relation) -> Tuple[str, str]:
    """Reconcile and return the rendered otelcol config and the Pebble `_reload` env var."""
    state_in = State(
        leader=True,
        relations=[relation, SEND_REMOTE_WRITE],
        containers=otelcol_container,
        model=MODEL,
    )
    state_out = ctx.run(ctx.on.update_status(), state=state_in)
    otelcol = state_out.get_container("otelcol")
    config = otelcol.get_filesystem(ctx).joinpath(*CONFIG_PATH.strip("/").split("/"))
    return config.read_text(), otelcol.plan.services[SERVICE_NAME].environment["_reload"]


def test_scrape_job_order_does_not_change_config(ctx, otelcol_container):
    # GIVEN the same scrape jobs, published by a provider in every possible order
    rendered = set()
    for jobs in itertools.permutations(SCRAPE_JOBS):
        relation = Relation(
            "metrics-endpoint",
            remote_app_data={
                "scrape_jobs": json.dumps(list(jobs)),
                "scrape_metadata": SCRAPE_METADATA,
            },
        )
        # WHEN the charm reconciles
        rendered.add(_rendered_config(ctx, otelcol_container, relation))

    # THEN the config file and the `_reload` hash are identical, so otelcol is not restarted
    assert len(rendered) == 1
    config, _ = rendered.pop()
    for job in SCRAPE_JOBS:
        assert job["job_name"] in config

