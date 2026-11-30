# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Feature: custom Pebble log labels can be promoted to Loki labels via config."""

import pytest
from ops.testing import Relation, State

from src.constants import CONFIG_PATH, DEFAULT_LOKI_LABELS
from tests.unit.helpers import get_otelcol_file


def _promoted_labels(cfg) -> list[str]:
    value = cfg["processors"]["attributes/send-loki-logs"]["actions"][0]["value"]
    return [label.strip() for label in value.split(",")]


def _state(config, otelcol_container) -> State:
    return State(
        containers=otelcol_container,
        relations=[Relation("send-loki-logs", remote_app_name="loki")],
        config=config,
    )


def test_loki_extra_labels_are_appended_to_the_defaults(ctx, otelcol_container):
    # GIVEN the loki_extra_labels config set to a comma-separated list
    # WHEN any event executes the reconciler
    state_out = ctx.run(
        ctx.on.update_status(),
        _state({"loki_extra_labels": "app, spark_job_id"}, otelcol_container),
    )
    # THEN the defaults are still promoted, with the custom labels appended
    cfg = get_otelcol_file(state_out, ctx, CONFIG_PATH)
    assert _promoted_labels(cfg) == list(DEFAULT_LOKI_LABELS) + ["app", "spark_job_id"]


@pytest.mark.parametrize(
    "config",
    [
        {},  # unset: ops returns None for a config option with no default
        {"loki_extra_labels": ""},  # explicitly empty
        {"loki_extra_labels": "  ,  "},  # whitespace-only entries
    ],
)
def test_falsy_loki_extra_labels_promote_only_the_defaults(ctx, otelcol_container, config):
    # GIVEN a falsy loki_extra_labels config
    # WHEN any event executes the reconciler
    state_out = ctx.run(ctx.on.update_status(), _state(config, otelcol_container))
    # THEN only the default labels are promoted
    cfg = get_otelcol_file(state_out, ctx, CONFIG_PATH)
    assert _promoted_labels(cfg) == list(DEFAULT_LOKI_LABELS)
