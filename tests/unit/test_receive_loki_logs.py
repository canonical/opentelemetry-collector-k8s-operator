# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

import json

from ops.testing import Relation, State


def test_loki_endpoint_is_published_on_any_event(ctx, otelcol_container):
    """The Loki push endpoint is published even if relation-changed was missed.

    If the relation's events fired while the otelcol container wasn't ready, the charm
    returned early and the library never published the endpoint.
    """
    # GIVEN a receive-loki-logs relation that has no endpoint in the unit databag
    receive_loki_logs = Relation("receive-loki-logs", remote_app_name="zinc")
    state = State(relations=[receive_loki_logs], containers=otelcol_container)

    # WHEN a non-relation event fires
    state_out = ctx.run(ctx.on.update_status(), state)

    # THEN the endpoint is published
    local_unit_data = state_out.get_relation(receive_loki_logs.id).local_unit_data
    url = json.loads(local_unit_data["endpoint"])["url"]
    assert url.startswith("http://")
    assert url.endswith(":3500/loki/api/v1/push")


def test_loki_endpoint_matches_relation_changed(ctx, otelcol_container):
    """The endpoint published on reconcile is the one the library publishes on relation-changed."""
    receive_loki_logs = Relation("receive-loki-logs", remote_app_name="zinc")
    state = State(relations=[receive_loki_logs], containers=otelcol_container)

    on_update_status = ctx.run(ctx.on.update_status(), state)
    on_relation_changed = ctx.run(ctx.on.relation_changed(receive_loki_logs), state)

    assert (
        on_update_status.get_relation(receive_loki_logs.id).local_unit_data["endpoint"]
        == on_relation_changed.get_relation(receive_loki_logs.id).local_unit_data["endpoint"]
    )
