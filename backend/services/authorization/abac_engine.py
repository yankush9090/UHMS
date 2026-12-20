"""Deterministic bounded ABAC AST validator, evaluator, and permission-pattern matcher."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from common.exceptions import ValidationException

MAX_AST_DEPTH = 6
MAX_AST_NODES = 50
_LOGICAL_OPS = frozenset({"all", "any", "not"})
_COMPARISON_OPS = frozenset({"eq", "neq", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "intersects"})
_PRESENCE_OPS = frozenset({"exists", "is_null"})
_TEMPORAL_OPS = frozenset({"time_between", "day_in", "age_hours_lte"})
_ALL_OPS = _LOGICAL_OPS | _COMPARISON_OPS | _PRESENCE_OPS | _TEMPORAL_OPS
_ALLOWED_ROOT_NAMESPACES = frozenset({"subject", "tenant", "resource", "action", "context"})


def permission_matches_pattern(permission_code: str, pattern: str) -> bool:
    """Match `<module>:<resource>:<action>` against an exact code or wildcard pattern."""
    if pattern in {"*", "*:*:*"}:
        return True
    p_parts = permission_code.split(":")
    pat_parts = pattern.split(":")
    if len(p_parts) != 3 or len(pat_parts) != 3:
        return permission_code == pattern
    return all(pat == "*" or pat == actual for actual, pat in zip(p_parts, pat_parts, strict=True))


def _is_attr_ref(val: Any) -> bool:
    if not isinstance(val, str) or "." not in val and val != "action":
        return False
    root = val.split(".", 1)[0]
    return root in _ALLOWED_ROOT_NAMESPACES


def validate_abac_ast(ast: Any, *, _depth: int = 1, _counter: list[int] | None = None) -> None:
    """Validate an ABAC JSON condition AST against bounded depth, node count, and operator whitelist."""
    if _counter is None:
        _counter = [0]
    _counter[0] += 1
    if _depth > MAX_AST_DEPTH:
        raise ValidationException(
            f"ABAC condition AST exceeds maximum depth ({MAX_AST_DEPTH}).",
            error_code="INVALID_ABAC_AST",
        )
    if _counter[0] > MAX_AST_NODES:
        raise ValidationException(
            f"ABAC condition AST exceeds maximum node count ({MAX_AST_NODES}).",
            error_code="INVALID_ABAC_AST",
        )
    if not isinstance(ast, dict) or len(ast) != 1:
        raise ValidationException(
            "Each ABAC AST node must be a single-operator JSON object.",
            error_code="INVALID_ABAC_AST",
        )

    op, operand = next(iter(ast.items()))
    if op not in _ALL_OPS:
        raise ValidationException(f"Unsupported ABAC operator '{op}'.", error_code="INVALID_ABAC_AST")

    if op in {"all", "any"}:
        if not isinstance(operand, list) or not operand:
            raise ValidationException(f"Operator '{op}' requires a non-empty list.", error_code="INVALID_ABAC_AST")
        for child in operand:
            validate_abac_ast(child, _depth=_depth + 1, _counter=_counter)
        return

    if op == "not":
        validate_abac_ast(operand, _depth=_depth + 1, _counter=_counter)
        return

    if op in _PRESENCE_OPS:
        if not _is_attr_ref(operand):
            raise ValidationException(f"Operator '{op}' requires a valid attribute path.", error_code="INVALID_ABAC_AST")
        return

    if op == "time_between":
        if (
            not isinstance(operand, list)
            or len(operand) != 3
            or not _is_attr_ref(operand[0])
            or not isinstance(operand[1], str)
            or not isinstance(operand[2], str)
        ):
            raise ValidationException("Operator 'time_between' expects [attr, 'HH:MM', 'HH:MM'].", error_code="INVALID_ABAC_AST")
        return

    if op == "day_in":
        if not isinstance(operand, list) or len(operand) != 2 or not _is_attr_ref(operand[0]) or not isinstance(operand[1], list):
            raise ValidationException("Operator 'day_in' expects [attr, ['mon', ...]].", error_code="INVALID_ABAC_AST")
        return

    if op == "age_hours_lte":
        if not isinstance(operand, list) or len(operand) != 2 or not _is_attr_ref(operand[0]) or not isinstance(operand[1], int | float):
            raise ValidationException("Operator 'age_hours_lte' expects [attr, numeric_hours].", error_code="INVALID_ABAC_AST")
        return

    if not isinstance(operand, list) or len(operand) != 2:
        raise ValidationException(f"Comparison operator '{op}' requires [left, right].", error_code="INVALID_ABAC_AST")


def _resolve_value(val: Any, env: dict[str, Any]) -> Any:
    if isinstance(val, str):
        if val == "action":
            return env.get("action")
        root = val.split(".", 1)[0]
        if "." in val and root in _ALLOWED_ROOT_NAMESPACES:
            cur: Any = env.get(root)
            for part in val.split(".")[1:]:
                if isinstance(cur, dict):
                    cur = cur.get(part)
                else:
                    return None
            return cur
    return val


def _hhmm_to_minutes(hhmm: str) -> int | None:
    parts = hhmm.strip().split(":")
    if len(parts) != 2:
        return None
    try:
        h, m = int(parts[0]), int(parts[1])
        if 0 <= h <= 23 and 0 <= m <= 59:
            return h * 60 + m
    except ValueError:
        return None
    return None


def evaluate_abac_ast(ast: dict[str, Any], env: dict[str, Any], *, _depth: int = 1) -> bool:
    """Safely evaluate a validated ABAC AST against normalized attribute dictionaries."""
    if _depth > MAX_AST_DEPTH or not isinstance(ast, dict) or len(ast) != 1:
        return False

    op, operand = next(iter(ast.items()))
    if op == "all":
        return isinstance(operand, list) and bool(operand) and all(evaluate_abac_ast(c, env, _depth=_depth + 1) for c in operand)
    if op == "any":
        return isinstance(operand, list) and any(evaluate_abac_ast(c, env, _depth=_depth + 1) for c in operand)
    if op == "not":
        return not evaluate_abac_ast(operand, env, _depth=_depth + 1)

    if op == "exists":
        return _resolve_value(operand, env) is not None
    if op == "is_null":
        return _resolve_value(operand, env) is None

    if op == "time_between":
        cur_str = _resolve_value(operand[0], env)
        if not isinstance(cur_str, str):
            return False
        cur_m = _hhmm_to_minutes(cur_str)
        start_m = _hhmm_to_minutes(str(operand[1]))
        end_m = _hhmm_to_minutes(str(operand[2]))
        if cur_m is None or start_m is None or end_m is None:
            return False
        if start_m <= end_m:
            return start_m <= cur_m <= end_m
        return cur_m >= start_m or cur_m <= end_m

    if op == "day_in":
        cur_day = _resolve_value(operand[0], env)
        allowed = {str(d).lower() for d in operand[1]}
        return isinstance(cur_day, str) and cur_day.lower() in allowed

    if op == "age_hours_lte":
        raw_ts = _resolve_value(operand[0], env)
        if not isinstance(raw_ts, str):
            return False
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            age_h = (datetime.now(UTC) - dt).total_seconds() / 3600.0
            return 0.0 <= age_h <= float(operand[1])
        except ValueError:
            return False

    left = _resolve_value(operand[0], env)
    right = _resolve_value(operand[1], env)

    if op == "eq":
        return left == right
    if op == "neq":
        return left != right
    if op == "in":
        return isinstance(right, list | tuple | set) and left in right
    if op == "not_in":
        return isinstance(right, list | tuple | set) and left not in right
    if op == "contains":
        return isinstance(left, list | tuple | set) and right in left
    if op == "intersects":
        if not isinstance(left, list | tuple | set) or not isinstance(right, list | tuple | set):
            return False
        return bool(set(left).intersection(set(right)))
    if op in {"gt", "gte", "lt", "lte"}:
        if left is None or right is None:
            return False
        try:
            if op == "gt":
                return left > right
            if op == "gte":
                return left >= right
            if op == "lt":
                return left < right
            return left <= right
        except TypeError:
            return False
    return False


def build_temporal_context(timezone_name: str = "UTC") -> dict[str, Any]:
    """Build deterministic runtime temporal attributes in hospital/UTC timezone."""
    now_utc = datetime.now(UTC)
    try:
        tz = ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        tz = UTC
    local_dt = now_utc.astimezone(tz)
    return {
        "utc_hour": now_utc.hour,
        "utc_weekday": now_utc.strftime("%a").lower(),
        "local_time": local_dt.strftime("%H:%M"),
        "local_weekday": local_dt.strftime("%a").lower(),
        "tenant_timezone": str(tz),
    }
