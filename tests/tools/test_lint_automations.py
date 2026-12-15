"""Tests for tools/lint_automations.py."""
from __future__ import annotations

from pathlib import Path

from tools.lint_automations import (
    is_integration_event_entity,
    lint_data,
    lint_file,
    lint_yaml_text,
    load_valid_event_types,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_valid_event_types_loaded_from_const() -> None:
    assert load_valid_event_types() == frozenset(
        {"single_press", "double_press", "long_press"}
    )


def test_entity_id_detection() -> None:
    assert is_integration_event_entity("event.bedroom_sonoff_r5_1_bottom_left")
    assert is_integration_event_entity("event.r5_70369702_top_center")
    assert not is_integration_event_entity("event.other_device_button")
    assert not is_integration_event_entity("sensor.r5_top_left")


def test_single_click_trigger_is_rejected() -> None:
    text = """
id: r5_bad
alias: R5 bad trigger
triggers:
  - trigger: event.received
    target:
      entity_id: event.bedroom_sonoff_r5_1_bottom_left
    options:
      event_type:
        - Single Click
actions: []
"""
    valid = load_valid_event_types()
    problems = lint_yaml_text(text, valid)
    assert len(problems) == 1
    assert problems[0].value == "Single Click"
    assert "invalid event_type" in problems[0].message


def test_valid_trigger_passes() -> None:
    text = """
id: r5_ok
triggers:
  - trigger: event.received
    target:
      entity_id: event.bedroom_sonoff_r5_1_top_left
    options:
      event_type:
        - single_press
        - long_press
conditions: []
actions: []
"""
    assert lint_yaml_text(text, load_valid_event_types()) == []


def test_state_trigger_with_event_type_attribute() -> None:
    valid = load_valid_event_types()
    bad = """
id: legacy_bad
triggers:
  - platform: state
    entity_id: event.r5_70369702_top_left
    attribute: event_type
    to: Double Click
"""
    problems = lint_yaml_text(bad, valid)
    assert len(problems) == 1
    assert problems[0].value == "Double Click"

    good = bad.replace("Double Click", "double_press")
    assert lint_yaml_text(good, valid) == []


def test_event_trigger_with_event_data() -> None:
    valid = load_valid_event_types()
    bad = """
id: event_trigger_bad
triggers:
  - trigger: event
    event_type: state_changed
    event_data:
      entity_id: event.r5_70369702_bottom_right
      event_type: Single Click
"""
    problems = lint_yaml_text(bad, valid)
    assert len(problems) == 1
    assert problems[0].value == "Single Click"


def test_condition_state_with_event_type_attribute() -> None:
    valid = load_valid_event_types()
    text = """
id: cond_bad
triggers:
  - trigger: event.received
    target:
      entity_id: event.r5_70369702_top_left
    options:
      event_type: [single_press]
conditions:
  - condition: state
    entity_id: event.r5_70369702_top_left
    attribute: event_type
    state: Single Click
actions: []
"""
    problems = lint_yaml_text(text, valid)
    assert len(problems) == 1
    assert {problem.value for problem in problems} == {"Single Click"}


def test_unrelated_entities_are_ignored() -> None:
    valid = load_valid_event_types()
    text = """
id: other
triggers:
  - trigger: event.received
    target:
      entity_id: event.some_other_integration_button
    options:
      event_type: [Single Click]
  - trigger: state
    entity_id: input_button.press
    to: "Single Click"
"""
    assert lint_yaml_text(text, valid) == []


def test_ha_yaml_tags_are_tolerated() -> None:
    valid = load_valid_event_types()
    text = """
id: tagged
alias: !include alias.yaml
triggers:
  - trigger: event.received
    target:
      entity_id: event.r5_70369702_top_left
    options:
      event_type: !secret r5_event_type
"""
    assert lint_yaml_text(text, valid) == []


def test_repo_automations_are_valid() -> None:
    valid = load_valid_event_types()
    files = sorted((PROJECT_ROOT / "examples" / "automations").glob("*.yaml"))
    assert files
    problems = []
    for path in files:
        problems.extend(lint_file(path, valid))
    assert problems == []


def test_list_of_automations_and_direct_data() -> None:
    valid = load_valid_event_types()
    data = [
        {
            "id": "ok",
            "triggers": [
                {
                    "trigger": "event.received",
                    "target": {"entity_id": "event.r5_70369702_top_left"},
                    "options": {"event_type": ["single_press"]},
                }
            ],
        },
        {
            "id": "bad",
            "conditions": [
                {
                    "condition": "state",
                    "entity_id": "event.r5_70369702_top_left",
                    "attribute": "event_type",
                    "state": "Long Click",
                }
            ],
        },
    ]
    problems = lint_data(data, valid)
    assert len(problems) == 1
    assert problems[0].value == "Long Click"


def test_yaml_parse_error_reported() -> None:
    problems = lint_yaml_text("triggers: [unclosed", load_valid_event_types())
    assert len(problems) == 1
    assert "YAML parse error" in problems[0].message
