# -*- coding: utf-8 -*-
"""Task Scheduler authority for the persistent KDQN guard."""
import os
import tempfile
import xml.etree.ElementTree as ET

import lib.common as common


TASK_NAME = common.CURRENT_TASK_NAME
TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"
TASK_XML_VERSION = "1.4"
SYSTEM_SID = "S-1-5-18"
SYSTEM_PRINCIPAL_ID = "LocalSystem"
MODE_SOURCE = "source"
MODE_PACKAGED = "packaged"
_KNOWN_TASK_STATES = frozenset(("ready", "running", "queued", "never"))


def _qname(name):
    return "{{{}}}{}".format(TASK_NAMESPACE, name)


def _text(value):
    return "" if value is None else str(value)


def _quote_arg(path):
    return '"{}"'.format(str(path).replace('"', ""))


def _normalize_mode(mode, packaged=None):
    """Return the scheduler action mode, or None for an invalid mode."""
    if packaged is not None:
        if not isinstance(packaged, bool):
            return None
        explicit = MODE_PACKAGED if packaged else MODE_SOURCE
        if mode is None:
            return explicit
        nested = _normalize_mode(mode)
        return explicit if nested == explicit else None
    if mode is None:
        return MODE_PACKAGED if common.is_frozen() else MODE_SOURCE
    if isinstance(mode, bool):
        return MODE_PACKAGED if mode else MODE_SOURCE
    mode = str(mode).strip().casefold()
    if mode in (MODE_SOURCE, MODE_PACKAGED):
        return mode
    return None


def resolve_guard_action(mode=None, require_exists=False, packaged=None):
    """Return the installed guard action as a serializable dict.

    The selected mode is authoritative: source mode never falls back to a
    frozen payload left behind by an earlier installation.
    """
    # Preserve the old resolve_guard_action(True) calling convention.
    if isinstance(mode, bool) and require_exists is False:
        require_exists = mode
        mode = None
    mode = _normalize_mode(mode, packaged=packaged)
    if mode is None:
        return None

    if mode == MODE_PACKAGED:
        frozen = common.get_frozen_guard_path()
        action = {
            "command": frozen,
            "arguments": "",
            "working_directory": common.APP_DIR,
            "frozen": True,
        }
    else:
        pythonw = common.get_pythonw_path()
        script = common.get_installed_guard_script()
        if not pythonw or not common.is_protected_runtime(pythonw):
            return None
        action = {
            "command": pythonw,
            "arguments": _quote_arg(script),
            "working_directory": common.APP_DIR,
            "frozen": False,
        }

    if require_exists:
        if not action["command"] or not os.path.isfile(action["command"]):
            return None
        if not action["frozen"] and not os.path.isfile(common.get_installed_guard_script()):
            return None
    return action


def _action_matches_mode(action, mode=None, packaged=None):
    """Reject a supplied action that does not match an explicit mode."""
    if mode is None and packaged is None:
        return True
    expected = _normalize_mode(mode, packaged=packaged)
    return expected is not None and bool(action.get("frozen")) == (expected == MODE_PACKAGED)


def build_task_xml(action=None, mode=None, packaged=None):
    """Build the canonical SYSTEM guard task XML."""
    action = action or resolve_guard_action(mode=mode, packaged=packaged)
    if not action:
        raise ValueError("guard action is unavailable")
    if not _action_matches_mode(action, mode=mode, packaged=packaged):
        raise ValueError("guard action does not match requested mode")

    root = ET.Element(_qname("Task"), {"version": TASK_XML_VERSION})
    registration = ET.SubElement(root, _qname("RegistrationInfo"))
    ET.SubElement(registration, _qname("Description")).text = (
        "KDQN TimeShield persistent block enforcement guard"
    )

    triggers = ET.SubElement(root, _qname("Triggers"))
    logon = ET.SubElement(triggers, _qname("LogonTrigger"))
    ET.SubElement(logon, _qname("Enabled")).text = "true"

    principals = ET.SubElement(root, _qname("Principals"))
    principal = ET.SubElement(
        principals, _qname("Principal"), {"id": SYSTEM_PRINCIPAL_ID}
    )
    ET.SubElement(principal, _qname("UserId")).text = SYSTEM_SID
    # Windows' own SYSTEM tasks omit LogonType; the SID identifies the account.
    ET.SubElement(principal, _qname("RunLevel")).text = "HighestAvailable"

    settings = ET.SubElement(root, _qname("Settings"))
    ET.SubElement(settings, _qname("MultipleInstancesPolicy")).text = "IgnoreNew"
    ET.SubElement(settings, _qname("DisallowStartIfOnBatteries")).text = "false"
    ET.SubElement(settings, _qname("StopIfGoingOnBatteries")).text = "false"
    ET.SubElement(settings, _qname("StartWhenAvailable")).text = "true"
    ET.SubElement(settings, _qname("ExecutionTimeLimit")).text = "PT0S"
    ET.SubElement(settings, _qname("Enabled")).text = "true"
    restart = ET.SubElement(settings, _qname("RestartOnFailure"))
    ET.SubElement(restart, _qname("Interval")).text = common.TASK_RESTART_DELAY
    ET.SubElement(restart, _qname("Count")).text = str(common.TASK_RESTART_COUNT)

    actions = ET.SubElement(
        root, _qname("Actions"), {"Context": SYSTEM_PRINCIPAL_ID}
    )
    exec_node = ET.SubElement(actions, _qname("Exec"))
    ET.SubElement(exec_node, _qname("Command")).text = action["command"]
    ET.SubElement(exec_node, _qname("Arguments")).text = action.get("arguments", "")
    ET.SubElement(exec_node, _qname("WorkingDirectory")).text = common.APP_DIR

    ET.register_namespace("", TASK_NAMESPACE)
    # Task Scheduler's XML importer expects a UTF-16 document with a BOM.
    body = ET.tostring(root, encoding="unicode", xml_declaration=False)
    return '<?xml version="1.0" encoding="UTF-16"?>\n' + body


def _local_name(tag):
    return tag.rsplit("}", 1)[-1]


def _find(root, name):
    if root is None:
        return None
    for node in root.iter():
        if _local_name(node.tag) == name:
            return node
    return None


def parse_task_xml(xml_text):
    """Extract the fields used by read-only task verification."""
    root = ET.fromstring(xml_text)
    values = {}
    for name in (
        "UserId", "RunLevel", "MultipleInstancesPolicy",
        "StartWhenAvailable", "ExecutionTimeLimit", "Interval", "Count",
        "Command", "Arguments", "WorkingDirectory",
    ):
        node = _find(root, name)
        values[name] = _text(node.text if node is not None else "")
    trigger = _find(root, "LogonTrigger")
    trigger_enabled = _find(trigger, "Enabled") if trigger is not None else None
    values["LogonTriggerPresent"] = "true" if trigger is not None else "false"
    values["LogonTriggerEnabled"] = _text(
        trigger_enabled.text if trigger_enabled is not None else (
            "true" if trigger is not None else ""
        )
    )
    settings = _find(root, "Settings")
    task_enabled = _find(settings, "Enabled")
    values["TaskEnabled"] = _text(
        task_enabled.text if task_enabled is not None else (
            "true" if settings is not None else ""
        )
    )
    values["TaskVersion"] = root.attrib.get("version", "")
    principal = _find(root, "Principal")
    values["PrincipalId"] = principal.attrib.get("id", "") if principal is not None else ""
    return values


def verify_task_xml(xml_text, expected_action=None):
    """Verify the canonical task contract without running schtasks."""
    try:
        values = parse_task_xml(xml_text)
    except (ET.ParseError, TypeError, ValueError) as exc:
        return False, "invalid task XML: {}".format(exc), {}

    checks = {
        "PrincipalId": SYSTEM_PRINCIPAL_ID,
        "UserId": SYSTEM_SID,
        "RunLevel": "HighestAvailable",
        "MultipleInstancesPolicy": "IgnoreNew",
        "StartWhenAvailable": "true",
        "ExecutionTimeLimit": "PT0S",
        "Interval": common.TASK_RESTART_DELAY,
        "Count": str(common.TASK_RESTART_COUNT),
        "TaskEnabled": "true",
        "LogonTriggerPresent": "true",
        "LogonTriggerEnabled": "true",
        "WorkingDirectory": common.APP_DIR,
    }
    if expected_action:
        checks.update({
            "Command": expected_action.get("command", ""),
            "Arguments": expected_action.get("arguments", ""),
            "WorkingDirectory": common.APP_DIR,
        })

    failures = []
    for key, expected in checks.items():
        actual = values.get(key, "")
        if actual.casefold() != _text(expected).casefold():
            failures.append("{}={!r}, expected {!r}".format(key, actual, expected))
    if failures:
        return False, "task contract mismatch: " + "; ".join(failures), values
    return True, "task XML contract OK", values


def _run(args, timeout=30):
    rc, out, err = common.run_cmd(args, timeout=timeout)
    if rc != 0:
        return False, (err or out or "schtasks failed").strip()
    return True, (out or "OK").strip()


def create_or_update(action=None, mode=None, packaged=None):
    """Create or replace the one current task from canonical XML."""
    action = action or resolve_guard_action(
        mode=mode, packaged=packaged, require_exists=True,
    )
    if not action:
        return False, "installed guard action is missing"
    if not _action_matches_mode(action, mode=mode, packaged=packaged):
        return False, "guard action does not match requested mode"
    try:
        xml_text = build_task_xml(action, mode=mode, packaged=packaged)
    except ValueError as exc:
        return False, str(exc)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-16", suffix=".xml", delete=False
        ) as stream:
            stream.write(xml_text)
            temp_path = stream.name
        return _run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", temp_path, "/F"])
    except OSError as exc:
        return False, "cannot stage task XML: {}".format(exc)
    finally:
        if temp_path:
            try:
                os.remove(temp_path)
            except OSError:
                pass


def query_xml():
    """Read the current task XML without mutating the machine."""
    rc, out, err = common.run_cmd(
        ["schtasks", "/Query", "/TN", TASK_NAME, "/XML"], timeout=20
    )
    if rc != 0:
        return False, "", (err or out or "task not found").strip()
    return True, out, "task XML read"


def query_state():
    """Read the current task state from localized-safe key/value output."""
    rc, out, err = common.run_cmd(
        ["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"],
        timeout=20,
    )
    if rc != 0:
        return False, "", (err or out or "task not found").strip()
    state = ""
    for line in out.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().casefold()
        if key in ("scheduled task state", "task state", "status"):
            state = value.strip()
            break
    normalized_state = state.casefold()
    if normalized_state == "disabled":
        return False, state, "current task is disabled"
    if normalized_state not in _KNOWN_TASK_STATES:
        return False, state or "unknown", "unrecognized current task state; refusing to trust it"
    return True, state, "current task state read"


def verify_registered(mode=None, action=None, packaged=None):
    """Verify existence and exact action/settings of the current task."""
    action = action or resolve_guard_action(mode=mode, packaged=packaged)
    if not action:
        return False, "expected guard action is unavailable"
    if not _action_matches_mode(action, mode=mode, packaged=packaged):
        return False, "guard action does not match requested mode"
    ok, xml_text, message = query_xml()
    if not ok:
        return False, message
    ok, message, _values = verify_task_xml(xml_text, expected_action=action)
    return ok, message


def run_task():
    return _run(["schtasks", "/Run", "/TN", TASK_NAME])


def disable_task():
    return _run(["schtasks", "/Change", "/TN", TASK_NAME, "/DISABLE"])


def end_task():
    return _run(["schtasks", "/End", "/TN", TASK_NAME])


def delete_task():
    return _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
