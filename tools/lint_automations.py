#!/usr/bin/env python3
"""Lint automation YAML files for invalid ewelink_remote_local event types.

The integration only fires the event types in
``custom_components/ewelink_remote_local/const.py`` (``EVENT_TYPES``). Home
Assistant accepts any string in a trigger/condition, so a typo such as
``Single Click`` saves without error but never fires.

Usage:
  lint_automations.py PATH [PATH ...]
  lint_automations.py automations/*.yaml

Exits 0 when no invalid event types are found, 1 on lint or parse errors.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable
from dataclasses import dataclass
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONST_PATH = PROJECT_ROOT / "custom_components" / "ewelink_remote_local" / "const.py"

# Entity IDs created by the integration end with the translation key of the
# button (BUTTON_KEYS in const.py), e.g. event.r5_70369702_top_left.
BUTTON_KEYS = (
    "top_left",
    "top_center",
    "top_right",
    "bottom_left",
    "bottom_center",
    "bottom_right",
)
EVENT_ENTITY_RE = re.compile(r"^event\.[a-z0-9_]+_(?:" + "|".join(BUTTON_KEYS) + r")$")

# Values produced for HA YAML tags that cannot be resolved offline.
UNRESOLVED_TAG_PREFIX = "__yaml_unresolved_"


@dataclass(frozen=True)
class LintError:
    """One invalid event type (or parse error) found by the linter."""

    source: str
    location: str
    value: Any
    message: str

    def format(self) -> str:
        """Format the error as a single line for console output."""
        return f"{self.source}: {self.location}: {self.message}"


def load_valid_event_types(const_path: Path = CONST_PATH) -> frozenset[str]:
    """Read EVENT_TYPES from the integration's const.py without importing HA."""
    spec = importlib.util.spec_from_file_location(
        "_ewelink_remote_local_const_lint", const_path
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {const_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    event_types = getattr(module, "EVENT_TYPES", None)
    if not event_types:
        raise RuntimeError(f"EVENT_TYPES not found in {const_path}")
    return frozenset(str(value) for value in event_types)


def is_integration_event_entity(entity_id: str) -> bool:
    """True if entity_id looks like a button event entity of this integration."""
    return bool(EVENT_ENTITY_RE.match(entity_id.strip().lower()))


def _yaml_loader() -> tuple[Any, Any]:
    try:
        import yaml
    except ImportError as err:  # pragma: no cover - PyYAML is in .venv
        raise RuntimeError("PyYAML is required to lint YAML automation files") from err

    # Build the loader dynamically because PyYAML has no type stubs, so
    # subclassing yaml.SafeLoader directly would fail under mypy strict.
    AutomationLoader: Any = type("AutomationLoader", (yaml.SafeLoader,), {})

    def _unresolved(loader: Any, node: Any) -> str:
        tag = str(node.tag).lstrip("!")
        return f"{UNRESOLVED_TAG_PREFIX}{tag}__"

    for tag in (
        "!include",
        "!include_dir_list",
        "!include_dir_named",
        "!include_dir_merge_list",
        "!include_dir_merge_named",
        "!secret",
        "!env_var",
        "!input",
    ):
        AutomationLoader.add_constructor(tag, _unresolved)

    return yaml, AutomationLoader


def load_yaml_documents(text: str) -> list[Any]:
    """Parse YAML, tolerating HA's !include/!secret/!input tags."""
    yaml, loader = _yaml_loader()
    return list(yaml.load_all(text, Loader=loader))


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _as_strings(value: Any) -> list[str]:
    return [item.strip() for item in _as_list(value) if isinstance(item, str)]


def _iter_automations(data: Any) -> Iterable[dict[str, Any]]:
    if isinstance(data, list):
        for item in data:
            yield from _iter_automations(item)
    elif isinstance(data, dict):
        nested = data.get("automation")
        if isinstance(nested, (list, dict)):
            yield from _iter_automations(nested)
        else:
            yield data


def _collect_entity_ids(node: Any) -> list[str]:
    if not isinstance(node, dict):
        return []
    ids = _as_strings(node.get("entity_id"))
    target = node.get("target")
    if isinstance(target, dict):
        ids.extend(_as_strings(target.get("entity_id")))
    event_data = node.get("event_data")
    if isinstance(event_data, dict):
        ids.extend(_collect_entity_ids(event_data))
    return ids


def _references_integration_entity(node: dict[str, Any]) -> bool:
    return any(
        is_integration_event_entity(entity_id)
        for entity_id in _collect_entity_ids(node)
    )


def _is_template(value: str) -> bool:
    return "{{" in value or "{%" in value


def _validate_values(
    value: Any,
    *,
    valid_types: frozenset[str],
    source: str,
    location: str,
    problems: list[LintError],
) -> None:
    for candidate in _as_strings(value):
        if candidate.startswith(UNRESOLVED_TAG_PREFIX) or _is_template(candidate):
            continue
        if candidate not in valid_types:
            allowed = ", ".join(sorted(valid_types))
            problems.append(
                LintError(
                    source=source,
                    location=location,
                    value=candidate,
                    message=(
                        f"invalid event_type {candidate!r}; valid types: {allowed}"
                    ),
                )
            )


def _trigger_kind(node: dict[str, Any]) -> str | None:
    kind = node.get("trigger")
    if isinstance(kind, str):
        return kind
    legacy = node.get("platform")
    if isinstance(legacy, str):
        return legacy
    return None


def _check_trigger(
    kind: str,
    node: dict[str, Any],
    *,
    valid_types: frozenset[str],
    source: str,
    location: str,
    problems: list[LintError],
) -> None:
    if kind == "event.received":
        if not _references_integration_entity(node):
            return
        options = node.get("options")
        if isinstance(options, dict) and "event_type" in options:
            _validate_values(
                options["event_type"],
                valid_types=valid_types,
                source=source,
                location=f"{location}.options.event_type",
                problems=problems,
            )
        if "event_type" in node:
            _validate_values(
                node["event_type"],
                valid_types=valid_types,
                source=source,
                location=f"{location}.event_type",
                problems=problems,
            )
    elif kind == "state":
        if not _references_integration_entity(node):
            return
        if node.get("attribute") != "event_type":
            return
        for key in ("to", "from"):
            if key in node:
                _validate_values(
                    node[key],
                    valid_types=valid_types,
                    source=source,
                    location=f"{location}.{key}",
                    problems=problems,
                )
    elif kind == "event":
        event_data = node.get("event_data")
        if not isinstance(event_data, dict):
            return
        ids = _collect_entity_ids(node) + _collect_entity_ids(event_data)
        if not any(is_integration_event_entity(entity_id) for entity_id in ids):
            return
        if "event_type" in event_data:
            _validate_values(
                event_data["event_type"],
                valid_types=valid_types,
                source=source,
                location=f"{location}.event_data.event_type",
                problems=problems,
            )


def _check_condition(
    kind: str,
    node: dict[str, Any],
    *,
    valid_types: frozenset[str],
    source: str,
    location: str,
    problems: list[LintError],
) -> None:
    if kind != "state":
        return
    if not _references_integration_entity(node):
        return
    if node.get("attribute") != "event_type":
        return
    if "state" in node:
        _validate_values(
            node["state"],
            valid_types=valid_types,
            source=source,
            location=f"{location}.state",
            problems=problems,
        )
    for key in ("to", "from"):
        if key in node:
            _validate_values(
                node[key],
                valid_types=valid_types,
                source=source,
                location=f"{location}.{key}",
                problems=problems,
            )


def _walk(
    node: Any,
    *,
    path: str,
    valid_types: frozenset[str],
    source: str,
    problems: list[LintError],
) -> None:
    if isinstance(node, dict):
        kind = _trigger_kind(node)
        if kind is not None:
            _check_trigger(
                kind,
                node,
                valid_types=valid_types,
                source=source,
                location=path,
                problems=problems,
            )
        condition = node.get("condition")
        if isinstance(condition, str):
            _check_condition(
                condition,
                node,
                valid_types=valid_types,
                source=source,
                location=path,
                problems=problems,
            )
        for key, value in node.items():
            _walk(
                value,
                path=f"{path}.{key}",
                valid_types=valid_types,
                source=source,
                problems=problems,
            )
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk(
                item,
                path=f"{path}[{index}]",
                valid_types=valid_types,
                source=source,
                problems=problems,
            )


def lint_data(
    data: Any,
    valid_types: frozenset[str],
    *,
    source: str = "<memory>",
) -> list[LintError]:
    """Lint parsed automation data (one automation, list, or mapping)."""
    problems: list[LintError] = []
    for automation in _iter_automations(data):
        identifier = automation.get("id") or automation.get("alias") or "<unnamed>"
        _walk(
            automation,
            path=f"automation[{identifier}]",
            valid_types=valid_types,
            source=source,
            problems=problems,
        )
    return problems


def lint_yaml_text(
    text: str,
    valid_types: frozenset[str],
    *,
    source: str = "<memory>",
) -> list[LintError]:
    """Lint the YAML text of an automations file."""
    yaml, _loader = _yaml_loader()
    try:
        documents = load_yaml_documents(text)
    except yaml.YAMLError as err:
        return [
            LintError(
                source=source,
                location="<yaml>",
                value=None,
                message=f"YAML parse error: {err}",
            )
        ]
    problems: list[LintError] = []
    for document in documents:
        problems.extend(lint_data(document, valid_types, source=source))
    return problems


def lint_file(path: Path, valid_types: frozenset[str]) -> list[LintError]:
    """Lint one YAML file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        return [
            LintError(
                source=str(path),
                location="<file>",
                value=None,
                message=f"could not read file: {err}",
            )
        ]
    return lint_yaml_text(text, valid_types, source=str(path))


def _expand_paths(raw_paths: list[str]) -> list[Path]:
    paths: list[Path] = []
    for raw in raw_paths:
        path = Path(raw)
        if path.is_dir():
            paths.extend(
                sorted(
                    item
                    for item in path.iterdir()
                    if item.is_file() and item.suffix in {".yaml", ".yml"}
                )
            )
        else:
            paths.append(path)
    return paths


def main(argv: list[str] | None = None) -> int:
    """Lint automation YAML files and print any invalid event types.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code: 0 when clean, 1 when problems are found.
    """
    parser = argparse.ArgumentParser(
        description=(
            "Lint automations YAML for invalid ewelink_remote_local event types."
        )
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="automation YAML file(s) or directory containing .yaml files",
    )
    args = parser.parse_args(argv)

    valid_types = load_valid_event_types()
    paths = _expand_paths(args.paths)
    problems: list[LintError] = []
    for path in paths:
        problems.extend(lint_file(path, valid_types))

    for problem in problems:
        print(problem.format())
    if problems:
        print(
            f"{len(problems)} error(s) in {len(paths)} file(s)",
            file=sys.stderr,
        )
        return 1
    print(
        f"OK: {len(paths)} file(s) checked; valid event types: "
        + ", ".join(sorted(valid_types))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
