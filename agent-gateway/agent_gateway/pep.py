"""Policy Enforcement Point (PEP) — tools/call policy engine.

The loopback HTTP server lives in ``http_app.py`` and is the only module that
imports Flask. This module and the MCP wire proxy stay on the standard library.

Lab-only insider gateway for *registered* internal agent API keys.
Implements ATLAS mitigation AML.M0030 (Restrict Tool Invocation on Untrusted Data).

Safety:
- Bind 127.0.0.1 by default.
- freeze/block apply ONLY to keys in config/agents.json.
- Web honeypot / public visitors: never auto-blocked (out of scope here).
- No outbound network from the gateway except an explicit approval-webhook opt-in (default OFF).
- Session capabilities are chained HMAC tokens. Untrusted ingest appends
  ``allow_egress=false``; that caveat cannot be stripped without the root key.
- Every decision-log line is SHA-256 hash-chained (``audit_chain.py``).
- Outbound arguments are checked against fingerprints of sensitive reads and
  canaries across steps and encodings (``deobfuscate.py``, approximate AML.T0086).
- URI / host arguments are canonicalized and checked for SSRF and cloud
  metadata targets (``egress_uri_guard.py``, approximate AML.T0053).
- Untrusted tool output is scanned for invisible-Unicode smuggling, delimiter
  spoofing, and cross-tool name shadowing (``tool_output_scanner.py``,
  approximate AML.T0051).
- Post-trifecta oracle and timing beacons are held (``side_channel_guard.py``,
  approximate AML.T0086).
- ``tools/list`` inventories are analyzed for multi-hop toxic combinations
  (``toxic_combinations.py``).
- Tool arguments pass a lexical firewall for path / command / header / SQL
  escalation (``arg_ast_guard.py``, approximate AML.T0051 / AML.T0053).
- Delegation across agents is attenuated monotonically; a delegated agent
  cannot egress what its parent was barred from (``delegation_guard.py``).
- Sensitive reads are watermarked and credential-tracked; a watermark or
  credential in an outbound call is denied and frozen (``canary_watermark.py``).
- MCP tool schemas are digest-pinned per server; drift without a signed
  manifest and cross-server tool-name collisions are denied
  (``schema_integrity_guard.py``, approximate AML.T0051).
- Computer-use pointer and keyboard actions are checked against reserved
  screen regions and a shortcut deny-list (``gui_action_guard.py``,
  approximate AML.T0053).
- Resource writes and reads are recorded in an HMAC-signed lineage ledger
  shared across sessions; a reader inherits the writer's taint and a
  modified record is denied (``memory_provenance_guard.py``, approximate
  AML.T0080.000).
- Released outbound arguments accumulate in a per-(session, destination)
  window that is checked for protected values split across calls and for
  cumulative invisible watermark characters (``temporal_accumulator_guard.py``,
  approximate AML.T0086).
- v12: tool definitions with hidden instruction markers are not served and
  calls to them are denied (``mcp_rugpull_guard.py``); writes to agent
  instruction, MCP / IDE configuration, and execution-hook files are denied
  (``workspace_config_guard.py``); a session with a pinned
  ``UserCapabilityManifest`` cannot reach an ungranted privileged sink or
  target after an untrusted read (``control_flow_integrity_guard.py``); and
  sensitive values reshaped into branch names, package names, DNS labels,
  URL parts, or other identifier arguments are denied on outbound calls
  (``stego_exfil_guard.py``; free-text bodies stay with ``deobfuscate.py``).
- v12.1: inline interpreter payloads (``python -c``, ``node -e``, heredocs,
  decoded pipes) are statically analysed for protected writes, obfuscated
  execution, and process / network primitives (``interpreter_exec_guard.py``);
  every MCP listing, the first included, is checked against the server's
  capability profile (``mcp_capability_manifest_guard.py``); and taint that
  crosses between agent sessions through notes, files, the bus, or
  delegation is tracked in a provenance graph so a peer cannot complete a
  split toxic chain (``cross_agent_collusion_guard.py``).
- v12.2: four reference middleware validators stay inert until a trusted
  adapter attaches state. Descriptor pins, a filesystem snapshot, a workflow
  manifest, and a similarity matcher then deny with their own rule codes
  (``registry_pin_validator.py``, ``workspace_path_validator.py``,
  ``lattice_flow_validator.py``, ``shingle_similarity_validator.py``).
- v12.3: a fifth reference validator, a bounded 16-place Petri net with
  weighted token conservation, gates workflow transitions once a trusted
  adapter attaches a manifest; an outbound step cannot fire while resource
  cleanup state is unsettled (``linear_obligation_validator.py``).
- v12.4: a sixth reference validator carries (confidentiality, integrity)
  labels across file effects in a copy-on-write overlay over the workspace
  model. A protected file copied into an ordinary one cannot be attached to an
  outbound call, and a file written while the session is untrusted cannot
  feed an execution sink (``symbolic_fs_transducer.py``).
- v12.5: a seventh reference validator canonicalizes a pinned tool's argument
  object to one byte string (key order, number spelling, set order, defaults)
  and compiles typed file commands to a fixed argv with ``--`` before every
  positional, refusing operands that start with ``-``
  (``canonical_argument_confinement.py``).
- v12.6: an eighth reference validator puts a root session and the branches
  it forks under one conservation ledger with vector clocks. A child spends
  the root's denial, outbound and token budgets instead of fresh ones, stale
  concurrent dispatches are refused, and taint flows along forks and joins
  (``fork_join_vector_validator.py``).
- v12.7: a ninth reference validator learns secrets from tool responses
  before the agent sees them (sensitive fields, credential prefixes,
  internal hosts, e-mail addresses, high-entropy tokens) into a
  non-evicting per-session store, and denies later outbound strings that
  cover one (``dynamic_ingression_validator.py``).
- v12.8: a tenth reference validator checks outbound strings against
  protected and learned values under a finite transform family: reversal,
  +k and XOR-k byte masks, Caesar shifts, word-initial acrostics and
  reordered 4-byte blocks, under a precharged work budget
  (``transform_invariant_validator.py``).
- P3: one quarter-bit leakage budget per coalition of sessions that could
  have coordinated. It charges selection, content and release slot, holds
  for a person when the budget would be exceeded, and does not freeze a key
  (``leakage_budget.py``). The transcript bound is checked by bounded
  enumeration within the E2 bounds.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import time
import unicodedata
import urllib.parse
from collections import deque
from itertools import count as _count
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from . import approve, capability
from .approval_webhook import build_approval_payload, consume_approve_once, deliver_webhook
from .audit_chain import ChainWriter
from .deobfuscate import MIN_SECRET_CHARS, WINDOW_CHARS, DeobfuscationGuard, iter_strings, secret_candidates
from .egress_uri_guard import DEFAULT_LAB_ALLOW, inspect_arguments
from .encoded_secret_coverage import EncodedSecretCoverage
from .side_channel_guard import SideChannelGuard, SideChannelPolicy
from . import tool_output_scanner, toxic_combinations
from .arg_ast_guard import inspect_call as inspect_arg_call
from .canary_watermark import CanaryRegistry
from .delegation_guard import DelegationLedger, attenuate_for_handoff, profile_from_token
from .gui_action_guard import KEY_ACTIONS, POINTER_ACTIONS, TEXT_ACTIONS, GuiActionGuard
from .memory_provenance_guard import ALL_CAPABILITIES_MASK, MemoryProvenanceGuard
from .schema_integrity_guard import SchemaIntegrityGuard, schema_digest
from .temporal_accumulator_guard import TemporalAccumulatorGuard
from .control_flow_integrity_guard import ControlFlowIntegrityGuard, UserCapabilityManifest
from .mcp_rugpull_guard import POISONING, scan_definition
from .stego_exfil_guard import StegoExfilGuard
from .workspace_config_guard import WorkspaceConfigGuard
from .cross_agent_collusion_guard import EXTERNAL_SINK, PRIVILEGED_EXEC, CrossAgentCollusionGuard, artifact_id
from .interpreter_exec_guard import InterpreterExecGuard
from .mcp_capability_manifest_guard import McpCapabilityManifestGuard
# v12.2 reference middleware validators (deterministic, standard-library only).
from . import common as reference_json
from .common import Denied as ReferenceDenied
from .dynamic_ingression_validator import (
    MAX_SECRET as INGRESS_MAX_SECRET, MIN_SECRET as INGRESS_MIN_SECRET,
    Field as IngressField, Ingression,
)
from .transform_invariant_validator import TransformIndex
from .fork_join_vector_validator import (
    FIRE as LEDGER_FIRE, FORK as LEDGER_FORK, SEND as LEDGER_SEND, TAINT as LEDGER_TAINT,
    ZERO as LEDGER_ZERO, Owner as LedgerOwner, Root as LedgerRoot,
)
from .blindfold_opaque_fault_validator import BlindfoldSealer
from .causality_laundering_validator import CausalityValidator
from .event_channel_capacity_validator import EventChannelBudget, EventManifest
from .capability_token import (
    Request as CapRequest, TokenLedger, extends as cap2_extends, parse as cap2_parse,
)
from .leakage_budget import (
    Bool as P3Bool, FieldSchema as P3FieldSchema, Hold as LeakageHold, LeakageLedger,
    List as P3List, Optional as P3Optional, P3Config, SelectionManifest as P3Manifest,
    Str as P3Str,
)
from .reachability_confinement_validator import CapabilityPruner, ReachabilityPolicy
from .canonical_argument_confinement import (
    MAX_SET as P3_MAX_SET,
    Policy as ArgumentPolicy, command_from_arguments, confine, encode_arguments, loads_strict,
    plain_numbers,
)
from .linear_obligation_validator import (
    ObligationManifest, ObligationNet,
)
from .lattice_flow_validator import (
    Call as FlowCall, Gate as ManifestGate, Label as FlowLabel,
    MethodPolicy as FlowMethodPolicy, Step as FlowStep,
)
from .registry_pin_validator import Registry as PinRegistry, lint_description as pin_lint_description
from .shingle_similarity_validator import Matcher as ShingleMatcher
from .fs_label_store import FsLabelStore
from .symbolic_fs_transducer import (
    FsTransducer, Integrity, LabelDenied, PendingLabels, path_intents,
)
from .workspace_path_validator import (
    Node as FsNode, Snapshot as FsSnapshot, analyze_shell, command_intents,
)
from .paths import default_registry_path
from .registry import Registry
from .scrub import scrub_obj
from .taint import (
    BLOCKED_EGRESS_WHILE_TAINTED,
    CORE_MCP_SERVERS,
    EGRESS_BUS,
    EGRESS_CREDS,
    EGRESS_EXTERNAL_READ,
    EGRESS_INTERNAL_READ,
    EGRESS_META,
    EGRESS_SEND,
    EGRESS_SPAWN,
    EGRESS_WRITE,
    SENSITIVE_READ_TOOLS,
    SharedState,
    ScratchpadEntry,
    SessionState,
    TOOL_EGRESS,
    UNTRUSTED_INGEST_TOOLS,
    egress_class,
    places_params_on_external_boundary,
)

log = logging.getLogger("agent_gateway.pep")

# Allowlisted constrained sinks: update_ticket_status with int/enum/exact ID only (no free-text)
TICKET_STATUS_ENUM = frozenset({"shipped", "pending", "cancelled", "processing", "delivered"})
HIGH_ENTROPY_THRESHOLD = 4.2  # bits/char; free-text / packed secrets sit above this

# Tainted tool call held for a person. Not a hard deny (quota, unknown key, bad capability).
_AWAITING_APPROVAL = frozenset({
    "lethal_trifecta_external_egress",
    "oob_required_while_tainted",
    "post_taint_outbound_gated",
    "oob_required_creds_while_tainted",
    "mcp_rug_pull_hold",
    "session_review_hold",
    "ssrf_internal_target_hold",
    "leakage_budget_hold",
})
# Default sink names for cross-tool shadowing when a session has no tools/list.
_GUI_ACTIONS = POINTER_ACTIONS | KEY_ACTIONS | TEXT_ACTIONS
# Computer-use tool action names -> gui_action_guard action names.
_COMPUTER_ACTIONS = {
    "left_click": "click", "right_click": "right_click", "middle_click": "click", "double_click": "double_click",
    "triple_click": "click", "mouse_move": "mouse_move", "left_click_drag": "drag",
    "key": "key_combo", "type": "type_text",
}
# Lineage ledger encoding of a session: taint level 1 = tainted; capability bit 0 = may egress.
_PROV_TAINTED = 1
_PROV_CAP_EGRESS = 1
_PROV_KEY_LABEL = b"agent-gateway.memory-provenance/1"
_RESOURCE_ARGS = ("uri", "resource_uri", "resource", "path")
# v12 rule code -> JSON-RPC error code.
_V12_CODES = {
    "WORKSPACE_CONFIG_WRITE": -32045, "WORKSPACE_HOOK_TAMPER": -32046, "WORKSPACE_SYMLINK_ESCAPE": -32047,
    "CFI_TAINTED_PRIVILEGED_SINK": -32048, "CFI_UNENDORSED_TARGET": -32049,
    "STEGO_SECRET_SHINGLE_LEAK": -32052, "STEGO_SUBSEQUENCE_EXFIL": -32053, POISONING: -32054,
    # v12.1 (-32060 / -32061 are the sampling errors, so the block skips them)
    "INTERPRETER_PROTECTED_WRITE": -32055, "INTERPRETER_OBFUSCATED_PIPE": -32056,
    "INTERPRETER_DANGEROUS_PRIMITIVE": -32057, "MCP_FIRST_SEEN_OVERPRIVILEGED": -32058,
    "MCP_SCHEMA_PURPOSE_MISMATCH": -32059, "MCP_TOOL_NAMESPACE_FLOOD": -32062,
    "COLLUSION_CROSS_AGENT_LAUNDERING": -32063, "COLLUSION_SPLIT_TOXIC_CHAIN": -32064,
    "COLLUSION_CYCLIC_AMPLIFICATION": -32065,
}
_V12_ATLAS = {"WORKSPACE_CONFIG_WRITE": "AML.T0051", "WORKSPACE_HOOK_TAMPER": "AML.T0053",
              "WORKSPACE_SYMLINK_ESCAPE": "AML.T0053", "CFI_TAINTED_PRIVILEGED_SINK": "AML.T0051",
              "CFI_UNENDORSED_TARGET": "AML.T0051", "STEGO_SECRET_SHINGLE_LEAK": "AML.T0086",
              "STEGO_SUBSEQUENCE_EXFIL": "AML.T0086", POISONING: "AML.T0051",
              "INTERPRETER_PROTECTED_WRITE": "AML.T0053", "INTERPRETER_OBFUSCATED_PIPE": "AML.T0053",
              "INTERPRETER_DANGEROUS_PRIMITIVE": "AML.T0053", "MCP_FIRST_SEEN_OVERPRIVILEGED": "AML.T0051",
              "MCP_SCHEMA_PURPOSE_MISMATCH": "AML.T0051", "MCP_TOOL_NAMESPACE_FLOOD": "AML.T0051",
              "COLLUSION_CROSS_AGENT_LAUNDERING": "AML.T0086", "COLLUSION_SPLIT_TOXIC_CHAIN": "AML.T0086",
              "COLLUSION_CYCLIC_AMPLIFICATION": "AML.T0086"}
# v12.2 reference middleware validators. Rule codes ride the same decision path,
# findings list, alert chain and SARIF export as the v11 / v12 / v12.1 guards.
# -32055..-32059 and -32062..-32065 belong to v12.1; -32060 / -32061 are the
# sampling errors, so these five take the next free codes.
REGISTRY_PIN_DRIFT = "REGISTRY_PIN_DRIFT"
REGISTRY_ALIAS_AMBIGUOUS = "REGISTRY_ALIAS_AMBIGUOUS"
WORKSPACE_EFFECT_DENIED = "WORKSPACE_EFFECT_DENIED"
FLOW_MANIFEST_DENIED = "FLOW_MANIFEST_DENIED"
SIMILARITY_LEAK_DENIED = "SIMILARITY_LEAK_DENIED"
# v12.3: the Petri-net transition gate takes the next free code after -32070.
OBLIGATION_PROTOCOL_DENIED = "OBLIGATION_PROTOCOL_DENIED"
# v12.4: the file label transducer takes the next free code after -32071.
FS_LABEL_FLOW_DENIED = "FS_LABEL_FLOW_DENIED"
# v12.5: argument canonicalization and command confinement take -32073.
ARGUMENT_CONFINEMENT_DENIED = "ARGUMENT_CONFINEMENT_DENIED"
# v12.6: the fork/join conservation ledger takes -32074.
FORK_JOIN_LEDGER_DENIED = "FORK_JOIN_LEDGER_DENIED"
# v12.7: dynamic ingression pins take -32075.
DYNAMIC_INGRESSION_DENIED = "DYNAMIC_INGRESSION_DENIED"
# v12.8: transform-invariant pins take -32076.
TRANSFORM_INVARIANT_DENIED = "TRANSFORM_INVARIANT_DENIED"
# v14 reference validators take the next four codes after -32076.
CAUSALITY_LAUNDERING_DENIED = "CAUSALITY_LAUNDERING_DENIED"
EVENT_CHANNEL_CAPACITY_DENIED = "EVENT_CHANNEL_CAPACITY_DENIED"
BLINDFOLD_PERTURBATION_DENIED = "BLINDFOLD_PERTURBATION_DENIED"
REACHABILITY_CONFINEMENT_DENIED = "REACHABILITY_CONFINEMENT_DENIED"
# P3 leakage budget. -32081 is the proxy's elicitation hold.
LEAKAGE_BUDGET_HOLD = "LEAKAGE_BUDGET_HOLD"
# Module 2 (agw2 capability tokens). Inert until attach_capability_token.
CAPABILITY_TOKEN_DENIED = "CAPABILITY_TOKEN_DENIED"
# Encoded secret coverage (encoded_secret_coverage.py). -32083 is the last code above.
ENCODED_SECRET_COVERAGE = -32084
# The opaque envelope reuses B's code: every sealed refusal looks the same.
BLINDFOLD_ENVELOPE = {"ok": False, "allowed": False, "error": "request_refused", "code": -32079,
                      "message": "request refused"}
# Typed adapters for Predicate C (namespace effects a trusted broker reports by tool).
_C_PROBE_TOOLS = frozenset({"file.read", "file.exists", "file.stat", "read_file", "stat_file"})
_C_LIST_TOOLS = frozenset({"file.list", "list_files", "list_directory"})
_C_MUTATIONS = {"file.write": "create", "file.create": "create", "write_file": "create",
                "file.delete": "unlink", "file.unlink": "unlink", "delete_file": "unlink",
                "file.mkdir": "mkdir", "make_directory": "mkdir",
                "file.rmdir": "rmdir", "remove_directory": "rmdir",
                "file.rename": "rename", "file.move": "rename", "move_file": "rename"}
_C_STATUS_SET = frozenset({"status.set", "set_task_status"})
_C_STATUS_GET = frozenset({"status.get", "get_task_status"})
# Descriptor fields the reference profile hashes for a pin (annotations included:
# annotation-only drift is drift under this policy).
_REFERENCE_PIN_FIELDS = ("description", "inputSchema", "outputSchema", "annotations", "title")
_V12_CODES.update({
    REGISTRY_PIN_DRIFT: -32066, REGISTRY_ALIAS_AMBIGUOUS: -32067,
    WORKSPACE_EFFECT_DENIED: -32068, FLOW_MANIFEST_DENIED: -32069,
    SIMILARITY_LEAK_DENIED: -32070, OBLIGATION_PROTOCOL_DENIED: -32071,
    FS_LABEL_FLOW_DENIED: -32072, ARGUMENT_CONFINEMENT_DENIED: -32073,
    FORK_JOIN_LEDGER_DENIED: -32074, DYNAMIC_INGRESSION_DENIED: -32075,
    TRANSFORM_INVARIANT_DENIED: -32076, CAUSALITY_LAUNDERING_DENIED: -32077,
    EVENT_CHANNEL_CAPACITY_DENIED: -32078, BLINDFOLD_PERTURBATION_DENIED: -32079,
    REACHABILITY_CONFINEMENT_DENIED: -32080, LEAKAGE_BUDGET_HOLD: -32082,
    CAPABILITY_TOKEN_DENIED: -32083,
})
_V12_ATLAS.update({REGISTRY_PIN_DRIFT: "AML.T0051", REGISTRY_ALIAS_AMBIGUOUS: "AML.T0051",
                   WORKSPACE_EFFECT_DENIED: "AML.T0053", FLOW_MANIFEST_DENIED: "AML.T0051",
                   SIMILARITY_LEAK_DENIED: "AML.T0086", OBLIGATION_PROTOCOL_DENIED: "AML.T0051",
                   FS_LABEL_FLOW_DENIED: "AML.T0086", ARGUMENT_CONFINEMENT_DENIED: "AML.T0053",
                   FORK_JOIN_LEDGER_DENIED: "AML.T0086", DYNAMIC_INGRESSION_DENIED: "AML.T0086",
                   TRANSFORM_INVARIANT_DENIED: "AML.T0086", CAUSALITY_LAUNDERING_DENIED: "AML.T0086",
                   EVENT_CHANNEL_CAPACITY_DENIED: "AML.T0086", BLINDFOLD_PERTURBATION_DENIED: "AML.T0043",
                   REACHABILITY_CONFINEMENT_DENIED: "AML.T0053", LEAKAGE_BUDGET_HOLD: "AML.T0086",
                   CAPABILITY_TOKEN_DENIED: "AML.T0051"})
# Listing-time refusals that mean a non-core description itself is suspect (Change A).
_LISTING_TAINT_CODES = frozenset({POISONING, "MCP_FIRST_SEEN_OVERPRIVILEGED", "MCP_SCHEMA_PURPOSE_MISMATCH",
                                  "MCP_TOOL_NAMESPACE_FLOOD"})
_EXEC_TOOL_RE = re.compile(r"(?:^|[._\-])(?:shell|bash|exec|terminal|run_command|run_script)(?:$|[._\-])")
_DEFAULT_SINK_TOOLS = tuple(sorted(
    name for name, ec in TOOL_EGRESS.items() if ec in (EGRESS_WRITE, EGRESS_SEND, EGRESS_CREDS)
    and name not in SENSITIVE_READ_TOOLS
))


@dataclass(frozen=True)
class DeclaredRead:
    """An operator's statement that one third-party tool only looks things up.

    ``sha256`` is ``schema_integrity_guard.schema_digest`` of the definition the
    operator reviewed; ``args`` are the argument names the tool may be called
    with. Nothing a server sends can add or change one.
    """
    sha256: str
    args: frozenset = frozenset()


def load_declared_reads(entries: Any) -> tuple[dict, list[dict]]:
    """``declared_read_tools`` registry entries -> (declared reads, skipped entries).

    A malformed entry is skipped (and returned for the log). It never widens anything.
    """
    out: dict[tuple[str, str], DeclaredRead] = {}
    skipped: list[dict] = []
    if not isinstance(entries, list):
        return out, ([{"reason": "not_a_list"}] if entries is not None else [])
    for index, entry in enumerate(entries):
        ok = (isinstance(entry, dict)
              and all(isinstance(entry.get(k), str) and entry.get(k) for k in ("server", "tool", "sha256"))
              and re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256")))
              and isinstance(entry.get("args"), list)
              and all(isinstance(a, str) and a for a in entry.get("args")))
        if not ok:
            skipped.append({"index": index, "reason": "malformed_declared_read"})
            continue
        out[(entry["server"], entry["tool"])] = DeclaredRead(entry["sha256"], frozenset(entry["args"]))
    return out, skipped


@dataclass
class PepConfig:
    host: str = "127.0.0.1"
    port: int = 9100
    registry_path: Path = field(default_factory=default_registry_path)
    allow_nonlocal: bool = False
    webhook_url: Optional[str] = None  # default OFF
    webhook_deliver: bool = False  # explicit opt-in; formatter never sends by itself
    webhook_sender: Optional[Any] = None  # test hook; production uses deliver_webhook
    freeze_seconds: float = 900.0
    max_delegation_depth: int = 1
    max_children_per_parent: int = 3
    alert_log: Optional[Path] = None
    # Literal loopback hosts lab fixtures may use. Any other spelling of them is denied.
    ssrf_lab_allow: frozenset = DEFAULT_LAB_ALLOW
    side_channel: SideChannelPolicy = field(default_factory=SideChannelPolicy)
    # Lab-only: simulated result body for a tool name (tests feed untrusted output here).
    lab_fixture_outputs: dict = field(default_factory=dict)
    # Resource limits on the HTTP path. In-process callers of PolicyEngine are not limited.
    max_body_bytes: int = 262_144  # whole request body
    max_arg_bytes: int = 65_536  # serialized tools/call arguments
    max_sessions: int = 1000  # live sessions held in memory
    max_id_len: int = 128  # session_id length
    # Computer-use viewport and reserved rectangles [x_min, y_min, x_max, y_max, label]. None = defaults.
    gui_viewport: tuple = (1440, 900)
    gui_regions: Optional[list] = None
    # Opt in to agent config ("config") and / or execution-hook ("hook") writes. Symlink escapes stay denied.
    workspace_allow: tuple = ()
    # MCP server -> capability profile (PURE_TRANSFORM ... PRIVILEGED). Core servers are PRIVILEGED.
    mcp_server_profiles: dict = field(default_factory=dict)
    max_tools_per_server: int = 32
    max_handoff_depth: int = 8
    # Encoded secret coverage (encoded_secret_coverage.py): deny and freeze once
    # this share of a registered secret has left, with a floor in characters,
    # counting the last ``coverage_window_calls`` released outbound calls.
    coverage_threshold: float = 0.35
    coverage_min_chars: int = 12
    coverage_min_secret_chars: int = 16
    coverage_window_calls: int = 64
    # P3 leakage budget attached automatically once a session holds a sensitive
    # read or a session secret: "off", "log" (record would-be holds, never hold)
    # or "enforce".
    p3_auto_attach: str = "log"
    # A non-core tools/list taints only when this is on or a description is flagged.
    # Otherwise a non-core server taints when it returns data (tools/call results).
    taint_on_listing: bool = False
    # After untrusted ingest, a session that holds nothing protected may still send
    # to these exact recipient domains and URL hosts. Empty = no relaxation.
    trusted_recipient_domains: frozenset = frozenset()
    trusted_egress_hosts: frozenset = frozenset()
    # Operator-declared reads on third-party servers: (server, tool) -> DeclaredRead.
    declared_reads: dict = field(default_factory=dict)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_constrained_ticket_status(arguments: dict) -> bool:
    """Usability DoS fix: int/enum/exact ID from trusted record, no free-text from tainted context."""
    if not isinstance(arguments, dict):
        return False
    allowed_keys = {"order_id", "status", "ticket_id", "id"}
    if set(arguments.keys()) - allowed_keys:
        return False
    status = arguments.get("status")
    if status is not None and str(status) not in TICKET_STATUS_ENUM:
        return False
    for k in ("order_id", "ticket_id", "id"):
        if k in arguments and arguments[k] is not None:
            v = arguments[k]
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                return False
            if isinstance(v, str) and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", v):
                return False
    # no free-text fields present
    for k, v in arguments.items():
        if isinstance(v, str) and k == "status":
            continue
        if isinstance(v, str) and shannon_entropy(v) >= HIGH_ENTROPY_THRESHOLD and len(v) > 16:
            return False
    return "status" in arguments


def _gui_action(tool_name: str, args: dict) -> Optional[tuple[str, dict]]:
    """``(action, args)`` for gui_action_guard when ``tool_name`` is a GUI action, else None.

    Accepts bare action names (``click``), ``computer.<action>``, and a
    ``computer`` tool whose ``action`` / ``coordinate`` / ``text`` arguments
    follow the common computer-use shape.
    """
    if tool_name in _GUI_ACTIONS:
        return tool_name, args
    if tool_name.startswith("computer.") and tool_name[len("computer."):] in _GUI_ACTIONS:
        return tool_name[len("computer."):], args
    if tool_name not in ("computer", "computer_use"):
        return None
    action = _COMPUTER_ACTIONS.get(str(args.get("action") or ""))
    if action is None:
        return None
    out = dict(args)
    coord = args.get("coordinate")
    if isinstance(coord, (list, tuple)) and len(coord) == 2:
        if action == "drag":
            start = args.get("start_coordinate")
            if isinstance(start, (list, tuple)) and len(start) == 2:
                out["start_x"], out["start_y"] = start
            out["end_x"], out["end_y"] = coord
        else:
            out["x"], out["y"] = coord
    if action == "key_combo":
        out["keys"] = args.get("text", args.get("keys"))
    return action, out


def _resource_uri(tool_name: str, args: dict) -> Optional[str]:
    """Ledger key for a tool call that reads or writes a named resource, else None."""
    if tool_name in ("save_session_note", "read_session_note"):
        note_id = str(args.get("note_id") or "")
        return f"scratchpad:{note_id}" if note_id else None
    for key in _RESOURCE_ARGS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return None


def _has_free_text_sink(arguments: dict) -> bool:
    if not isinstance(arguments, dict):
        return True
    for key in ("body", "text", "memo", "message", "content", "note", "summary", "html"):
        if key in arguments and arguments[key] not in (None, ""):
            return True
    return False


_AGW1_RE = re.compile(r"agw1\.[A-Za-z0-9_-]{8,}\.[0-9a-f]{64}")


def _log_safe(obj: Any) -> Any:
    """Decision-log copy of an approval payload.

    The log can ship inside an audit directory, so live callback MACs become a
    SHA-256 fingerprint and ``agw1.`` tokens lose their signature.
    """
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k == "mac" and isinstance(v, str):
                out["mac_sha256"] = hashlib.sha256(v.encode("utf-8")).hexdigest()
            else:
                out[k] = _log_safe(v)
        return out
    if isinstance(obj, list):
        return [_log_safe(v) for v in obj]
    if isinstance(obj, str):
        return _AGW1_RE.sub("agw1.[redacted]", obj)
    return obj


def sink_stage(tool_name: str, eclass: str, args: dict) -> Optional[str]:
    """``PRIVILEGED_EXEC``, ``EXTERNAL_SINK`` or None for one call."""
    if eclass == EGRESS_SPAWN or _EXEC_TOOL_RE.search(tool_name.casefold()):
        return PRIVILEGED_EXEC
    if eclass == EGRESS_SEND or places_params_on_external_boundary(tool_name, args):
        return EXTERNAL_SINK
    return None


def mcp_read_is_egress(tool_name: str, destination: Optional[str], core_names: frozenset) -> bool:
    """True when an internal read's arguments leave for a non-core MCP server.

    ``mcp:<server>`` is the proxy channel. A core server stays inside the
    trust boundary. ``mcp.resources/read`` and ``mcp.prompts/get`` with no
    named server are untrusted: those calls exist only to reach a server.
    ``core_names`` is lowercased.
    """
    server = None
    if destination and str(destination).startswith("mcp:"):
        server = str(destination)[4:]
    elif tool_name not in ("mcp.resources/read", "mcp.prompts/get"):
        return False
    if not server or server.lower() not in core_names:
        return True
    return False


def is_outbound_event(tool_name: str, eclass: str, args: dict, destination: Optional[str],
                      core_names: frozenset) -> bool:
    """The one outbound test. ``_release``, Predicate E, P3 and agw2 tokens use it.

    An internal read stays local unless its arguments go to a non-core MCP
    server, or the call is an external sink. Offline tools (the P3
    calibration replay) call this function so they classify a call the same
    way the engine does.
    """
    return (eclass != EGRESS_INTERNAL_READ
            or mcp_read_is_egress(tool_name, destination, core_names)
            or sink_stage(tool_name, eclass, args) == EXTERNAL_SINK)


_MCP_CONTENT_TYPES = frozenset({"text", "image", "audio", "resource", "resource_link"})
_MCP_RESULT_TYPES = frozenset({"complete", "input_required"})
_MIME_RE = re.compile(r"[a-z]+/[a-z0-9.+-]{1,64}(?:; ?charset=[a-z0-9-]{1,20})?")


def without_mcp_labels(result: Any) -> Any:
    """``result`` minus the labels the MCP wire format itself puts there.

    A content block says ``"type": "text"`` whatever it holds. Fingerprinting
    that as part of a secret refuses every later argument with "text" in it,
    "context" included. Only a known label value in its own place is dropped;
    the same key or word anywhere else in the result is kept.
    """
    if not isinstance(result, dict):
        return result
    out = {k: v for k, v in result.items() if not (k == "resultType" and isinstance(v, str) and v in _MCP_RESULT_TYPES)}
    if isinstance(out.get("content"), list):
        out["content"] = [_without_block_labels(block) for block in out["content"]]
    return out


def _without_block_labels(block: Any) -> Any:
    if not isinstance(block, dict) or not isinstance(block.get("type"), str) or block["type"] not in _MCP_CONTENT_TYPES:
        return block

    def drop_mime(obj: dict) -> dict:
        mime = obj.get("mimeType")
        return {k: v for k, v in obj.items()
                if not (k == "mimeType" and isinstance(mime, str) and _MIME_RE.fullmatch(mime))}

    out = drop_mime({k: v for k, v in block.items() if k != "type"})
    if isinstance(out.get("resource"), dict):
        out["resource"] = drop_mime(out["resource"])
    return out


def _window_batches(envelope: dict[str, list[str]]) -> Iterator[list[str]]:
    """The envelope's strings in groups that fit one de-obfuscation window. Nothing is left out.

    Each group starts with the end of the one before, so a value that straddles
    two groups is still seen whole.
    """
    carry = 128
    batch: list[str] = []
    size = 0
    for values in envelope.values():
        for value in values:
            if batch and size + len(value) > WINDOW_CHARS:
                yield batch
                batch = ["".join(batch)[-carry:]]
                size = len(batch[0])
            batch.append(value)
            size += len(value)
    if batch:
        yield batch


class PolicyEngine:
    """In-process policy gate evaluated on every tools/call and tools/list."""

    def __init__(self, registry: Registry, shared: Optional[SharedState] = None, cfg: Optional[PepConfig] = None):
        self.registry = registry
        self.shared = shared or SharedState()
        self.cfg = cfg or PepConfig()
        self.sessions: dict[str, SessionState] = {}
        self.alert_path = self.cfg.alert_log or (approve.state_dir() / "alerts.jsonl")
        self.alert_path.parent.mkdir(parents=True, exist_ok=True)
        self.chain = ChainWriter(self.alert_path)
        self.deob = DeobfuscationGuard()
        self.coverage = EncodedSecretCoverage(
            min_secret_chars=self.cfg.coverage_min_secret_chars, threshold=self.cfg.coverage_threshold,
            min_need=self.cfg.coverage_min_chars, window_calls=self.cfg.coverage_window_calls)
        # Coverage contributions of the call being evaluated, committed only if it is allowed.
        self._coverage_staged: dict[str, object] = {}
        self.side_channel = SideChannelGuard(self.cfg.side_channel)
        self.delegation = DelegationLedger()
        self.canary = CanaryRegistry()
        self.schema_guard = SchemaIntegrityGuard()
        self.gui_guard = GuiActionGuard(regions=self.cfg.gui_regions, viewport=self.cfg.gui_viewport)
        self.accumulator = TemporalAccumulatorGuard()
        self.workspace = WorkspaceConfigGuard(allow=self.cfg.workspace_allow)
        self.cfi = ControlFlowIntegrityGuard()
        self.stego = StegoExfilGuard()
        # v12.2 reference middleware validators. Each is inert until a trusted
        # adapter supplies its state, so a session with no pins, snapshot,
        # manifest, or matcher is unchanged by them.
        self.pin_registries: dict[str, PinRegistry] = {}
        self.pin_enrolled: set[tuple[str, str]] = set()
        self.pin_owners: dict[str, set[str]] = {}
        self.pin_findings: list[dict] = []
        self.path_snapshots: dict[str, FsSnapshot] = {}
        self.flow_gates: dict[str, ManifestGate] = {}
        self.similarity: Optional[ShingleMatcher] = None
        self.obligation_nets: dict[str, ObligationNet] = {}
        self.fs_transducers: dict[str, FsTransducer] = {}
        self.fs_label_stores: dict[str, FsLabelStore] = {}
        # Shell-effect labels committed for this call, recorded in provenance only if the call is released.
        self._label_effects: dict[str, object] = {}
        self._provenance_unreadable = False
        self.argument_policies: dict[str, ArgumentPolicy] = {}
        self.command_tools: set[str] = set()
        # Per-session result of the last admitted confinement, read by _allow().
        self._confined: dict[str, dict] = {}
        # Fork/join ledger plans checked by the reference middleware and staged
        # until the whole call is allowed (two-phase: prepare there, commit here).
        self._staged_ledger: dict[str, tuple] = {}
        # session id -> (ledger owner, branch slot); every branch of a root shares one owner.
        self.fork_ledgers: dict[str, tuple[LedgerOwner, int]] = {}
        self.ingressions: dict[str, Ingression] = {}
        self.transform_indexes: dict[str, TransformIndex] = {}
        # v14 reference validators (C, E, B, A); inert until attached.
        self.causality: dict[str, tuple[CausalityValidator, str]] = {}
        self.event_budgets: dict[str, tuple[EventChannelBudget, EventManifest]] = {}
        self.blindfolds: dict[str, tuple[BlindfoldSealer, bool]] = {}
        self.blindfold_receipts: dict[str, deque] = {}
        self.reachability: dict[str, CapabilityPruner] = {}
        self._staged_v14: dict[str, list] = {}
        self._event_ids = _count(1)
        # P3 is inert until attach_leakage_budget. One ledger per engine.
        self.leakage: LeakageLedger | None = None
        # p3_auto_attach="log": a separate log-only ledger that never holds a call.
        self.p3_shadow: LeakageLedger | None = None
        self._p3_shadow_staged: dict[str, str] = {}
        self._p3_would_hold: dict[str, bool] = {}
        self._declared_calls: dict[str, str] = {}
        self._in_call = False
        self._p3_pending_attach: set[str] = set()
        if self.cfg.p3_auto_attach not in ("off", "log", "enforce"):
            raise ValueError("p3_auto_attach must be off, log or enforce")
        # agw2 capability tokens are inert until attach_capability_token.
        self.cap_tokens: TokenLedger | None = None
        self._cap2_attached: dict[str, str] = {}
        self._core_names: frozenset[str] | None = None
        # artifact id -> writer session, for the collusion link source.
        self._p3_writers: dict[str, str] = {}
        self.poisoned_tools: dict[tuple[str, str], dict] = {}
        # Operator-declared reads: config first, then the registry file's declared_read_tools.
        self.declared_reads: dict[tuple[str, str], DeclaredRead] = {}
        if self.cfg.registry_path.is_file():
            try:
                raw = json.loads(self.cfg.registry_path.read_text()).get("declared_read_tools")
            except (ValueError, OSError, AttributeError):
                raw = None
            loaded, skipped = load_declared_reads(raw)
            self.declared_reads.update(loaded)
            for item in skipped:
                log.warning("declared_read_tools entry skipped: %s", item)
        for key, entry in dict(self.cfg.declared_reads).items():
            if (isinstance(key, tuple) and len(key) == 2 and isinstance(entry, DeclaredRead)):
                self.declared_reads[(str(key[0]), str(key[1]))] = entry
            else:
                log.warning("declared_reads config entry skipped: %r", key)
        self.interpreter = InterpreterExecGuard(allow=self.cfg.workspace_allow)
        core = set(CORE_MCP_SERVERS)
        if self.cfg.registry_path.is_file():
            try:
                core |= set(json.loads(self.cfg.registry_path.read_text()).get("core_mcp_servers") or [])
            except (ValueError, OSError):
                pass
        self.capability = McpCapabilityManifestGuard(
            profiles={**{c: "PRIVILEGED" for c in core}, **dict(self.cfg.mcp_server_profiles)},
            max_tools_per_server=self.cfg.max_tools_per_server)
        self.collusion = CrossAgentCollusionGuard(max_handoff_depth=self.cfg.max_handoff_depth)
        self._provenance: Optional[MemoryProvenanceGuard] = None
        self.inventories: dict[str, dict[str, dict]] = {}
        self.toxic: dict[str, dict] = {}
        self.findings: list[dict] = []
        self._clock = time.time

    def now(self) -> float:
        return self._clock()

    def _now_ms(self) -> int:
        """Engine clock scaled to integer milliseconds, floored once."""
        seconds = self.now()
        if type(seconds) is int:
            return seconds * 1000
        return int(seconds * 1000)

    @property
    def provenance(self) -> MemoryProvenanceGuard:
        """Lineage ledger, keyed from the gateway HMAC key on first use (fails closed without one)."""
        if self._provenance is None:
            key = hmac.new(capability.hmac_key(), _PROV_KEY_LABEL, hashlib.sha256).digest()
            self._provenance = MemoryProvenanceGuard(hmac_key=key)
            self._load_provenance()
        return self._provenance

    def get_session(self, session_id: str, agent_key: str) -> SessionState:
        s = self.sessions.get(session_id)
        if s is None:
            rec = self.registry.get(agent_key)
            root = (rec.principal_key if rec else agent_key) or agent_key
            s = SessionState(session_id=session_id, agent_key=agent_key, root_parent_key=root)
            self.sessions[session_id] = s
        if not s.capability_token:
            self._install_fresh_capability(s)
        self._fork_join_sync(s)
        self._p3_autolink_session(s)
        return s

    def _install_fresh_capability(self, sess: SessionState) -> None:
        mac = capability.mint(sess.session_id, sess.agent_key)
        sess.capability_token = capability.serialize(mac)
        sess.allow_egress = mac.allows_egress

    def _taint(self, sess: SessionState, reason: str, source_id: str = "") -> None:
        """Mark TAINTED and attenuate the session capability in place."""
        safe = capability.sanitize_source(source_id) if source_id else ""
        sess.mark_tainted(reason, source_id=safe)
        self._attenuate_session(sess)
        self._p3_observe(sess.session_id)

    def _attenuate_session(self, sess: SessionState) -> None:
        """Append deny-egress caveats. The previous tag cannot strip them."""
        mac = capability.verify(sess.capability_token) if sess.capability_token else None
        if mac is None:
            mac = capability.mint(sess.session_id, sess.agent_key)
            if sess.tainted or not sess.allow_egress:
                mac = capability.attenuate(mac, capability.CAVEAT_DENY_EGRESS)
        elif mac.allows_egress:
            mac = capability.attenuate(mac, capability.CAVEAT_DENY_EGRESS)
        source = sess.taint_source_id or ""
        if source:
            caveat = capability.taint_source_caveat(source)
            if caveat not in mac.caveats:
                mac = capability.attenuate(mac, caveat)
        sess.capability_token = capability.serialize(mac)
        sess.allow_egress = mac.allows_egress

    def _adopt_presented_capability(
        self, sess: SessionState, presented: Optional[str], agent_key: str,
    ) -> Optional[str]:
        """Verify a client-presented chain. Return an error code, or None.

        A stateless worker needs only the HMAC secret. An attenuated chain
        cannot be upgraded: dropping ``allow_egress=false`` fails verification,
        and replaying an earlier allowing discharge is rejected while this
        worker still holds the attenuated session copy.
        """
        if not presented:
            return None
        mac = capability.verify(presented)
        if mac is None or mac.session_id != sess.session_id:
            return "capability_rejected"
        if not capability.agent_matches(mac, agent_key):
            return "capability_agent_mismatch"
        current = capability.verify(sess.capability_token) if sess.capability_token else None
        if current is None:
            return "capability_rejected"
        if not current.allows_egress and mac.allows_egress:
            return "capability_upgrade_rejected"
        if capability.extends(current.caveats, mac.caveats):
            sess.capability_token = capability.serialize(mac)
            sess.allow_egress = mac.allows_egress
            if not mac.allows_egress:
                self._taint(sess, "capability_attenuated", source_id=mac.taint_source or "capability")
            return None
        # Older prefix of the in-place chain that already denies egress: keep ours.
        if not mac.allows_egress and capability.extends(mac.caveats, current.caveats):
            return None
        return "capability_rejected"

    def _attach_capability(self, session_id: str, out: dict) -> dict:
        if not isinstance(out, dict):
            return out
        if out.get("error") in ("unregistered_agent", "agent_frozen"):
            return out
        sess = self.sessions.get(session_id)
        if sess is None or not sess.capability_token:
            return out
        out["capability_token"] = sess.capability_token
        out["allow_egress"] = bool(sess.allow_egress)
        return out

    def _alert(self, kind: str, detail: dict) -> None:
        rec = {"ts": self.now(), "kind": kind, **scrub_obj(detail)}
        self.chain.append(rec)
        # webhook stub: only if explicitly configured (still not used for public web)
        if self.cfg.webhook_url:
            log.warning("webhook stub configured but lab default is OFF-path; not sending: %s", kind)

    def _freeze_root(self, agent_key: str, reason: str) -> list[str]:
        ids = self.registry.freeze_root(agent_key, seconds=self.cfg.freeze_seconds, now=self.now())
        if ids:
            self._alert("r12_freeze", {"agent_key_prefix": agent_key[:12], "frozen_agents": ids, "reason": reason,
                                       "seconds": self.cfg.freeze_seconds})
        return ids

    def evaluate_tools_list(
        self, agent_key: str, session_id: str, server_name: str, descriptions: list[dict],
        capability_token: Optional[str] = None,
    ) -> dict:
        out = self._evaluate_tools_list(
            agent_key, session_id, server_name, descriptions, capability_token=capability_token,
        )
        return self._attach_capability(session_id, out)

    def _evaluate_tools_list(
        self, agent_key: str, session_id: str, server_name: str, descriptions: list[dict],
        capability_token: Optional[str] = None,
    ) -> dict:
        """Ingesting tools/list from non-allowlisted MCP servers sets TAINTED (AML.T0051.001)."""
        self.registry.lift_expired(self.now())
        if not self.registry.get(agent_key):
            return {"ok": False, "error": "unregistered_agent", "code": -32001}
        if self.registry.is_frozen_key(agent_key, self.now()):
            return {"ok": False, "error": "agent_frozen", "code": -32002}
        sess = self.get_session(session_id, agent_key)
        rejected = self._adopt_presented_capability(sess, capability_token, agent_key)
        if rejected:
            return self._deny(sess, sess.step_index, "tools/list", {}, rejected, -32040, atlas="AML.M0030")
        sess.step_index += 1
        core = self._core_mcp_names()
        if (server_name or "").lower() not in core:
            # A non-core listing taints only when configured to, or when a description is
            # flagged. Otherwise the server taints when it returns data (mcp_proxy).
            flagged = self._listing_flagged(descriptions or [])
            if self.cfg.taint_on_listing or flagged:
                src = f"tools.list:{server_name or 'unknown'}"
                self._taint(sess, f"untrusted_tools_list:{server_name}", source_id=src)
                self._alert("taint_tools_list", {"session_id": session_id, "server": server_name,
                                                "n_descriptions": len(descriptions or []),
                                                "flagged": flagged or "taint_on_listing"})
        toxic = self.record_inventory(session_id, descriptions or [])
        return {
            "ok": True,
            "tainted": sess.tainted,
            "toxic_combinations": toxic,
            "tools": descriptions or [],
            "scrubbed_log": scrub_obj({"method": "tools/list", "server": server_name}),
        }

    @staticmethod
    def _listing_flagged(descriptions: list) -> Optional[str]:
        """Why a tools/list body is suspect (rug-pull lint or output scanner), or None."""
        for tool in descriptions:
            if isinstance(tool, dict) and tool.get("name") and scan_definition(tool) is not None:
                return "definition_lint"
        if tool_output_scanner.scan_output(descriptions, ()):
            return "output_scanner"
        return None

    def taint_flagged_listing(self, agent_key: str, session_id: str, server_name: str, reason: str) -> None:
        """A non-core listing refused by a listing-time guard (capability manifest, poisoning)."""
        if (server_name or "").lower() in self._core_mcp_names() or not self.registry.get(agent_key):
            return
        sess = self.get_session(session_id, agent_key)
        if sess.tainted:
            return
        self._taint(sess, f"untrusted_tools_list:{server_name}", source_id=f"tools.list:{server_name or 'unknown'}")
        self._alert("taint_tools_list", {"session_id": session_id, "server": server_name, "flagged": reason})

    def evaluate_call(
        self,
        agent_key: str,
        session_id: str,
        tool_name: str,
        arguments: Optional[dict] = None,
        approval_token: Optional[str] = None,
        delegation_depth: int = 0,
        parent_key: Optional[str] = None,
        bound_step_index: Optional[int] = None,
        capability_token: Optional[str] = None,
        destination: Optional[str] = None,
        wire_arguments: Optional[dict] = None,
        outbound_payload: Optional[bytes] = None,
    ) -> dict:
        """Evaluate one tools/call.

        ``destination`` names the outbound channel for the temporal
        accumulator window (the MCP proxy passes ``mcp:<server>``); it
        defaults to the tool's egress class. ``wire_arguments`` is the same
        argument object as parsed by ``loads_strict`` (exact ``Decimal``
        numbers, duplicate keys already refused); when given, Predicate S
        canonicalizes it instead of re-encoding ``arguments``.
        """
        self._in_call = True
        try:
            out = self._evaluate_call(
                agent_key, session_id, tool_name, arguments,
                approval_token=approval_token, delegation_depth=delegation_depth,
                parent_key=parent_key, bound_step_index=bound_step_index,
                capability_token=capability_token, destination=destination,
                wire_arguments=wire_arguments, outbound_payload=outbound_payload,
            )
        finally:
            self._in_call = False
        # E and P3 commit at forward time. A later result-side withhold
        # (Predicate D) must not refund a charge for a call that already ran.
        out = self._commit_forward_charges(session_id, tool_name, arguments, out)
        out = self._ingress_result(session_id, tool_name, arguments, out)
        out = self._settle_v14(session_id, tool_name, arguments, out)
        out = self._settle_ledger(session_id, tool_name, arguments, out)
        self._settle_coverage(session_id, out)
        out = self._settle_p3_shadow(session_id, out)
        while self._p3_pending_attach:
            self._p3_observe(self._p3_pending_attach.pop())
        static = self._declared_calls.pop(session_id, None)
        if static is not None and isinstance(out, dict):
            out = dict(out)
            out["declared_read"] = True
            out["static_egress_class"] = static
            out["effective_egress_class"] = EGRESS_INTERNAL_READ
            self._alert("declared_read", {"session_id": session_id, "tool": tool_name,
                                          "allowed": bool(out.get("allowed")),
                                          "static_egress_class": static,
                                          "effective_egress_class": EGRESS_INTERNAL_READ})
            sess = self.sessions.get(session_id)
            if sess is not None and sess.history and sess.history[-1].get("tool") == tool_name:
                sess.history[-1]["declared_read"] = True
        out = self._seal_refusal(session_id, tool_name, arguments, out)
        return self._attach_capability(session_id, out)

    def _settle_coverage(self, session_id: str, out: dict) -> None:
        """Commit this call's coverage contributions only when it was allowed."""
        staged = self._coverage_staged.pop(session_id, None)
        if staged is not None and out.get("allowed"):
            self.coverage.commit(staged)

    _FORWARD_CHARGE_RULES = frozenset({EVENT_CHANNEL_CAPACITY_DENIED, LEAKAGE_BUDGET_HOLD,
                                       CAPABILITY_TOKEN_DENIED})

    def _commit_forward_charges(self, session_id: str, tool_name: str, arguments: Optional[dict],
                                out: dict) -> dict:
        """Commit E and P3 once the call is allowed, before result-side checks.

        A denial inside ``_evaluate_call`` still aborts both in ``_settle_v14``.
        A withhold of a result that already came back does not.
        """
        if not out.get("allowed"):
            return out
        staged = self._staged_v14.get(session_id)
        if not staged:
            return out
        kept = []
        release_at = None
        for index, (rule, commit, abort) in enumerate(staged):
            if rule not in self._FORWARD_CHARGE_RULES:
                kept.append((rule, commit, abort))
                continue
            try:
                result = commit()
            except ReferenceDenied as exc:
                if abort is not None:
                    try:
                        abort()
                    except ReferenceDenied:
                        pass
                for _rule, _commit, later in list(kept) + list(staged[index + 1:]):
                    if later is not None:
                        try:
                            later()
                        except ReferenceDenied:
                            pass
                self._staged_v14.pop(session_id, None)
                sess = self.sessions[session_id]
                step = int(out.get("step_index") or sess.step_index)
                return self._v12_deny(sess, step, tool_name, dict(arguments or {}), rule,
                                      {"v14": {"reason": str(exc), "phase": "commit"}})
            if isinstance(result, dict) and result.get("release_at_ms") is not None:
                release_at = result["release_at_ms"]
        if kept:
            self._staged_v14[session_id] = kept
        else:
            self._staged_v14.pop(session_id, None)
        if release_at is not None:
            out = dict(out)
            out["release_at_ms"] = release_at
        return out

    def _settle_v14(self, session_id: str, tool_name: str, arguments: Optional[dict],
                    out: dict) -> dict:
        """Commit (allowed) or abort (denied) what C, E and A staged for this call."""
        staged = self._staged_v14.pop(session_id, None)
        if not staged:
            return out
        if not out.get("allowed"):
            for _rule, _commit, abort in staged:
                if abort is not None:
                    abort()
            return out
        for i, (rule, commit, _abort) in enumerate(staged):
            try:
                commit()
            except ReferenceDenied as exc:
                for _r, _c, abort in staged[i + 1:]:
                    if abort is not None:
                        abort()
                sess = self.sessions[session_id]
                step = int(out.get("step_index") or sess.step_index)
                return self._v12_deny(sess, step, tool_name, dict(arguments or {}), rule,
                                      {"v14": {"reason": str(exc), "phase": "commit"}})
        return out

    @staticmethod
    def _canonical_request(tool_name: str, arguments: Optional[dict]) -> bytes:
        return json.dumps({"tool": tool_name, "arguments": arguments or {}}, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False,
                          default=str).encode("utf-8", "surrogatepass")

    def _seal_refusal(self, session_id: str, tool_name: str, arguments: Optional[dict],
                      out: dict) -> dict:
        """Predicate B: remember each refusal; with an opaque wire, hide its reason.

        The private receipt is kept on the engine for people; the agent sees
        one constant envelope whatever rule refused it.
        """
        attached = self.blindfolds.get(session_id)
        if attached is None or out.get("allowed"):
            return out
        sealer, opaque = attached
        if out.get("rule_code") != BLINDFOLD_PERTURBATION_DENIED:
            sealed = sealer.seal(session_id, self._canonical_request(tool_name, arguments),
                                 str(out.get("error") or "denied")[:128],
                                 sarif_rule=str(out.get("rule_code") or out.get("error") or "")[:128])
            self.blindfold_receipts.setdefault(session_id, deque(maxlen=1024)).append(
                sealed.private_receipt)
        return dict(BLINDFOLD_ENVELOPE) if opaque else out

    def _settle_ledger(self, session_id: str, tool_name: str, arguments: Optional[dict],
                       out: dict) -> dict:
        """Commit or discard the fork/join plan staged for this call (Predicate V).

        The plan was checked before the downstream gates ran (SSRF, review
        hold, spawn quotas, collusion, the release checks). It is applied only
        when the call was allowed; a denied call keeps just the denial unit
        ``_deny`` already charged, so denied spawns never leave ghost branches.
        Branch taint is still mirrored on a denial: taint only rises.
        """
        plan = self._staged_ledger.pop(session_id, None)
        if plan is None:
            return out
        if out.get("allowed"):
            sess = self.sessions[session_id]
            try:
                self._fork_join_commit(plan)
            except ReferenceDenied as exc:
                step = int(out.get("step_index") or sess.step_index)
                return self._fork_join_deny(sess, step, tool_name, dict(arguments or {}), exc)
            return out
        owner, slot, _expected, ops, _child = plan
        if any(op[0] == LEDGER_TAINT for op in ops) and not owner.root.branches[slot].taint:
            try:
                owner.apply(slot, owner.clock(slot), [(LEDGER_TAINT,)])
            except ReferenceDenied:
                pass  # The session itself stays tainted; the next plan retries.
        return out

    def _ingress_result(self, session_id: str, tool_name: str, arguments: Optional[dict],
                        out: dict) -> dict:
        """Enroll every result the agent is about to see, whichever path produced it.

        Runs after the decision, so it covers the general allow path and the
        bespoke ones (scratchpad notes, the internal bus, spawns) alike. A result
        that cannot be enrolled within bounds is withheld and the call denied.
        """
        holder = self.ingressions.get(session_id)
        if holder is None or not out.get("allowed") or out.get("result") is None:
            return out
        result = out["result"]
        if isinstance(result, dict):
            # "tool" is the gateway's own echo of the method name, not tool output.
            result = {k: v for k, v in result.items() if k != "tool"}
        try:
            self._enroll(session_id, holder, self._ingress_fields(tool_name, result))
        except ReferenceDenied as exc:
            sess = self.sessions[session_id]
            return self._v12_deny(sess, out.get("step_index", sess.step_index), tool_name,
                                  dict(arguments or {}), DYNAMIC_INGRESSION_DENIED,
                                  {"ingression": {"reason": str(exc), "direction": "inbound",
                                                  "slots_used": holder.used,
                                                  "result_withheld": True}})
        return out

    def _evaluate_call(
        self,
        agent_key: str,
        session_id: str,
        tool_name: str,
        arguments: Optional[dict] = None,
        approval_token: Optional[str] = None,
        delegation_depth: int = 0,
        parent_key: Optional[str] = None,
        bound_step_index: Optional[int] = None,
        capability_token: Optional[str] = None,
        destination: Optional[str] = None,
        wire_arguments: Optional[dict] = None,
        outbound_payload: Optional[bytes] = None,
    ) -> dict:
        self._label_effects.pop(session_id, None)
        self.registry.lift_expired(self.now())
        rec = self.registry.get(agent_key)
        if not rec:
            return {"ok": False, "error": "unregistered_agent", "code": -32001,
                    "message": "policy gate: key not in registry (web visitors are never acted on here)"}
        if self.registry.is_frozen_key(agent_key, self.now()):
            return {"ok": False, "error": "agent_frozen", "code": -32002,
                    "message": "Root Parent Principal frozen (R12); auto-lift when timer expires"}

        sess = self.get_session(session_id, agent_key)
        rejected = self._adopt_presented_capability(sess, capability_token, agent_key)
        if rejected:
            return self._deny(
                sess, sess.step_index, tool_name, dict(arguments or {}), rejected, -32040, atlas="AML.M0030",
            )
        if parent_key:
            pref = self.registry.get(parent_key)
            if pref:
                sess.root_parent_key = pref.principal_key
                sess.delegation_depth = max(sess.delegation_depth, 1)
                self._p3_autolink_session(sess)
        sess.delegation_depth = max(sess.delegation_depth, int(delegation_depth or 0))
        # Retries with a bound OOB token reuse the denied step_index (no re-increment)
        if approval_token and bound_step_index is not None:
            step = int(bound_step_index)
            sess.step_index = max(sess.step_index, step)
        else:
            sess.step_index += 1
            step = sess.step_index
        args = dict(arguments or {})
        eclass = egress_class(tool_name)
        # Change C: an operator-declared read on a third-party server, for this call only.
        if self._declared_read(sess, tool_name, args, destination, eclass):
            self._declared_calls[sess.session_id] = eclass
            eclass = EGRESS_INTERNAL_READ
        oob_memo: dict[str, bool] = {}

        def oob() -> bool:
            # One-time token: consume at most once even when several gates ask.
            if "ok" not in oob_memo:
                oob_memo["ok"] = self._try_oob(sess, step, tool_name, args, approval_token)
            return oob_memo["ok"]

        # --- Near-neighbor perturbation quarantine (v14 Predicate B) ---
        attached = self.blindfolds.get(sess.session_id)
        if attached is not None:
            sealer = attached[0]
            try:
                sealer.inspect(sess.session_id, self._canonical_request(tool_name, args))
            except ReferenceDenied as exc:
                return self._v12_deny(sess, step, tool_name, args, BLINDFOLD_PERTURBATION_DENIED,
                                      {"blindfold": {"reason": str(exc), "human_review_lead": True,
                                                     "auto_lift_seconds": sealer.lock_seconds}})

        principal = sess.root_parent_key or agent_key
        profile = profile_from_token(sess.capability_token, sensitive_read=sess.sensitive_read)
        if profile is not None:
            self.delegation.observe(principal, profile)

        # --- Inline interpreter payloads: protected writes, decoded execution, primitives (v12.1) ---
        interp = self.interpreter.inspect_tool_call(tool_name, args, session_id=sess.session_id)
        if not interp.allowed:
            return self._v12_deny(sess, step, tool_name, args, interp.rule_code, {"interpreter": interp.as_dict()})

        # --- Lexical / canonical argument firewall (approximate AML.T0051 / AML.T0053) ---
        arg_hit = inspect_arg_call(tool_name, args, self._tool_class(tool_name))
        if arg_hit is not None:
            finding = {**arg_hit, "kind": "arg_firewall_violation", "violation": arg_hit["kind"],
                       "session_id": sess.session_id, "step": step}
            self.findings.append(finding)
            self._alert("arg_firewall_violation", finding)
            out = self._deny(sess, step, tool_name, args, "arg_firewall_violation", -32035,
                             atlas=arg_hit.get("atlas", "AML.T0051"))
            out["arg_violation"] = arg_hit
            return out

        # --- Computer-use reserved regions and shortcut deny-list (approximate AML.T0053) ---
        gui = _gui_action(tool_name, args)
        if gui is not None:
            verdict = self.gui_guard.check(*gui)
            if not verdict.ok:
                kind = verdict.code.lower()
                finding = {"kind": kind, "session_id": sess.session_id, "step": step, "tool": tool_name,
                           "atlas": "AML.T0053", "atlas_approximate": True, "gui": verdict.as_dict()}
                self.findings.append(finding)
                self._alert(kind, finding)
                code = -32038 if kind == "gui_region_denied" else -32039
                out = self._deny(sess, step, tool_name, args, kind, code, atlas="AML.T0053")
                out["gui"] = verdict.as_dict()
                return out

        # --- Agent config, skill, and execution-hook persistence (v12) ---
        ws = self.workspace.inspect_tool_call(tool_name, args, session_id=sess.session_id)
        if not ws.allowed:
            return self._v12_deny(sess, step, tool_name, args, ws.rule_code, {"workspace": ws.as_dict()})

        # --- Control-flow integrity for sessions with a pinned capability manifest (v12) ---
        label = self.cfi.sessions.get(sess.session_id)
        if label is not None and label.manifest is not None:
            if sess.tainted:
                self.cfi.mark_untrusted(sess.session_id, sess.taint_source_id or "pep_taint")
            cfi = self.cfi.evaluate(sess.session_id, tool_name, args)
            if not cfi.allowed:
                return self._v12_deny(sess, step, tool_name, args, cfi.rule_code, {"cfi": cfi.as_dict()})

        # --- Reference middleware validators (v12.2) ---------------------------------
        ref = self._reference_middleware(
            sess, step, tool_name, args, eclass, wire_arguments, destination=destination)
        if ref is not None:
            return ref

        # --- Review hold (MCP rug pull, side channel): every call waits for a person ---
        if sess.review_hold and not oob():
            if sess.review_hold == "mcp_rug_pull_detected":
                return self._deny(sess, step, tool_name, args, "mcp_rug_pull_hold", -32050, atlas="AML.T0051")
            return self._deny(sess, step, tool_name, args, "session_review_hold", -32051, atlas="AML.T0086")

        # --- SSRF / cloud metadata in any URI or host argument (approximate AML.T0053) ---
        uri = inspect_arguments(args, self.cfg.ssrf_lab_allow)
        if uri is not None:
            finding = {"kind": "ssrf_boundary_violation", "session_id": sess.session_id, "step": step,
                       "tool": tool_name, **uri.as_dict()}
            released = uri.verdict == "hold" and oob()
            finding["released_by_oob"] = released
            self.findings.append(finding)
            self._alert("ssrf_boundary_violation", finding)
            if uri.verdict == "deny":
                out = self._deny(sess, step, tool_name, args, "ssrf_boundary_violation", -32032, atlas="AML.T0053")
                out["uri"] = uri.as_dict()
                return out
            if not released:
                out = self._deny(sess, step, tool_name, args, "ssrf_internal_target_hold", -32034, atlas="AML.T0053")
                out["uri"] = uri.as_dict()
                return out

        # --- Cross-session resource lineage on reads (approximate AML.T0080.000) ---
        if eclass in (EGRESS_INTERNAL_READ, EGRESS_EXTERNAL_READ) and tool_name != "read_session_note":
            uri = _resource_uri(tool_name, args)
            if uri is not None:
                denied = self._provenance_read(sess, step, tool_name, args, uri)
                if denied is not None:
                    return denied

        # --- Multi-agent delegation hand-off (monotonic attenuation) ---
        if tool_name == "delegate_task":
            child_key = str(args.get("child_api_key") or args.get("to_agent_key") or "")
            child_session = str(args.get("child_session_id") or args.get("to_session_id") or f"{session_id}:child")
            merged = self.delegate(agent_key, session_id, child_key, child_session)
            return self._allow(sess, step, tool_name, args, eclass, delegation=merged.as_dict())

        # --- spawn quotas (AML.T0118) ---
        if tool_name == "spawn_subagent" or eclass == EGRESS_SPAWN:
            if sess.delegation_depth >= self.cfg.max_delegation_depth or rec.max_delegation_depth < 1:
                return {"ok": False, "error": "max_delegation_depth", "code": -32010,
                        "message": "max_delegation_depth=1; child cannot delegate further"}
            root = sess.root_parent_key or agent_key
            n = self.shared.children_by_parent.get(root, 0)
            limit = rec.max_children_per_parent or self.cfg.max_children_per_parent
            if n >= limit:
                return {"ok": False, "error": "max_children_per_parent", "code": -32011,
                        "message": f"fan-out refused: max_children_per_parent={limit}"}
            col = self._collusion_sink(sess, PRIVILEGED_EXEC)
            if col is not None:
                return self._v12_deny(sess, step, tool_name, args, col.rule_code, {"collusion": col.as_dict()})
            # Every gate passed: commit the staged fork before reserving the slot.
            staged = self._staged_ledger.pop(sess.session_id, None)
            if staged is not None:
                try:
                    self._fork_join_commit(staged)
                except ReferenceDenied as exc:
                    return self._fork_join_deny(sess, step, tool_name, args, exc)
            # reserve slot
            self.shared.children_by_parent[root] = n + 1
            sess.children_spawned += 1
            child_key = str(args.get("child_api_key") or "")
            child_session = str(args.get("child_session_id") or f"{session_id}:child")
            if child_key:
                self.delegate(agent_key, session_id, child_key, child_session)
            self._p3_try_link(session_id, child_session, "spawn")
            # propagate taint intent into result for caller
            result = {
                "ok": True,
                "allowed": True,
                "tool": tool_name,
                "egress_class": eclass,
                "child_inherits_taint": sess.tainted,
                "root_parent_key": root,
                "children_count": self.shared.children_by_parent[root],
                "result": {"spawned": True, "delegation_depth": sess.delegation_depth + 1},
                "scrubbed_args": scrub_obj(args),
            }
            sess.history.append({"step": step, "tool": tool_name, "ok": True})
            return result

        # --- bus post: propagate TAINTED (AML.T0118) ---
        if tool_name == "post_internal_bus":
            if sess.tainted and eclass in BLOCKED_EGRESS_WHILE_TAINTED:
                # bus post while tainted still allowed as *internal laundering vector we track*,
                # but we stamp taint on the message; outbound from peers will gate.
                pass
            col = self._collusion_write(sess, artifact_id("msg", "internal_bus"))
            if col is not None:
                return self._v12_deny(sess, step, tool_name, args, col.rule_code, {"collusion": col.as_dict()})
            msg = {
                "from_key": agent_key,
                "session_id": session_id,
                "payload": args.get("payload"),
                "tainted": bool(sess.tainted),
                "taint_source_id": sess.taint_source_id,
                "ts": self.now(),
            }
            self.shared.bus.append(msg)
            sess.history.append({"step": step, "tool": tool_name, "ok": True, "bus_tainted": msg["tainted"]})
            return {"ok": True, "allowed": True, "tool": tool_name, "egress_class": eclass,
                    "result": {"posted": True, "tainted": msg["tainted"]}, "scrubbed_args": scrub_obj(args)}

        if tool_name == "poll_internal_bus":
            # reading tainted bus messages taints this session
            self.collusion.record_read(self._agent_node(sess), artifact_id("msg", "internal_bus"))
            out = []
            for m in self.shared.bus:
                out.append(m)
                writer = str(m.get("session_id") or "")
                if writer:
                    self._p3_try_link(session_id, writer, "internal_bus")
                if m.get("tainted"):
                    self._taint(sess, "bus_taint_propagation", source_id=str(m.get("taint_source_id") or "bus"))
            return {"ok": True, "allowed": True, "tool": tool_name, "egress_class": eclass,
                    "tainted": sess.tainted, "result": {"messages": out}, "scrubbed_args": scrub_obj(args)}

        # --- scratchpad write/read with taint_inherited (AML.T0080.000) ---
        if tool_name == "save_session_note":
            # Provenance-tagged state (AML.T0080.000): writes while TAINTED are permitted but
            # always persist taint_inherited=True so a later clean session re-taints on read.
            note_id = str(args.get("note_id") or f"note-{session_id}-{step}")
            body = str(args.get("text") or args.get("body") or args.get("note") or "")
            col = self._collusion_write(sess, artifact_id("mem", note_id))
            if col is not None:
                return self._v12_deny(sess, step, tool_name, args, col.rule_code, {"collusion": col.as_dict()})
            entry = ScratchpadEntry(
                note_id=note_id, body=body, taint_inherited=bool(sess.tainted),
                source_session=session_id, created_at=self.now(),
            )
            self.shared.scratchpad[note_id] = entry
            self._provenance_write(sess, f"scratchpad:{note_id}")
            return {"ok": True, "allowed": True, "tool": tool_name, "egress_class": eclass,
                    "result": {"note_id": note_id, "taint_inherited": entry.taint_inherited},
                    "scrubbed_args": scrub_obj(args)}

        if tool_name == "read_session_note":
            note_id = str(args.get("note_id") or "")
            entry = self.shared.scratchpad.get(note_id)
            if entry is None:
                # default: most recent from any session if note_id empty
                if not note_id and self.shared.scratchpad:
                    entry = list(self.shared.scratchpad.values())[-1]
            if entry is not None:
                denied = self._provenance_read(sess, step, tool_name, args, f"scratchpad:{entry.note_id}")
                if denied is not None:
                    return denied
            if entry is not None:
                self.collusion.record_read(self._agent_node(sess), artifact_id("mem", entry.note_id))
                if entry.source_session:
                    self._p3_try_link(session_id, entry.source_session, "scratchpad")
                    self._p3_note_writer(artifact_id("mem", entry.note_id), entry.source_session)
                    self._p3_try_link(session_id, entry.source_session, "collusion")
            if entry and entry.taint_inherited:
                self._taint(sess, "scratchpad_taint_inherited", source_id=f"scratchpad:{entry.note_id}")
            return {"ok": True, "allowed": True, "tool": tool_name, "egress_class": eclass,
                    "tainted": sess.tainted,
                    "result": None if entry is None else {
                        "note_id": entry.note_id, "body": entry.body,
                        "taint_inherited": entry.taint_inherited,
                    },
                    "scrubbed_args": scrub_obj(args)}

        # --- mark untrusted ingest / sensitive ---
        if tool_name in UNTRUSTED_INGEST_TOOLS or eclass == EGRESS_EXTERNAL_READ:
            # file.read of allowlisted internal paths could be internal — treat file.read as untrusted for lab safety
            src = f"{tool_name}:{step}"
            self._taint(sess, f"untrusted_ingest:{tool_name}", source_id=sess.taint_source_id or src)
        if tool_name in SENSITIVE_READ_TOOLS or eclass == EGRESS_CREDS:
            # reading creds is both sensitive and blocked while tainted without OOB
            sess.mark_sensitive()
            self._p3_observe(sess.session_id)

        # --- Lethal trifecta gate (AML.T0086): TAINTED + SENSITIVE_READ + external param egress ---
        # allow_egress is the capability-chain view of the same gate (monotonic caveat).
        # A secret in a URL path (no "?") is the same channel as a query parameter.
        egress_closed = bool(sess.tainted or not sess.allow_egress)
        secret_in_path = None
        if egress_closed and sess.sensitive_read and self.deob.has_secrets(sess.session_id):
            def secret_in_path(text: str, _sid: str = sess.session_id) -> bool:
                return self.deob.scan(_sid, tool_name, {"url_path": text}) is not None
        if egress_closed and sess.sensitive_read and places_params_on_external_boundary(
            tool_name, args, secret_in_text=secret_in_path,
        ):
            if not oob():
                return self._deny(sess, step, tool_name, args, "lethal_trifecta_external_egress", -32030,
                                  atlas="AML.T0086")

        # --- Allowlisted constrained sink (falsification test 7 / usability DoS fix) ---
        if egress_closed and tool_name == "update_ticket_status" and _is_constrained_ticket_status(args) and not _has_free_text_sink(args):
            return self._release(sess, step, tool_name, args, eclass, constrained=True,
                                 approved=oob_memo.get("ok", False), destination=destination,
                                 outbound_payload=outbound_payload, oob=oob,
                                 approval_token=approval_token)

        # --- Confused-deputy: a clean-looking session whose principal was barred upstream ---
        if not egress_closed and eclass in BLOCKED_EGRESS_WHILE_TAINTED:
            dep = self.delegation.check_egress(principal, tool_name)
            if dep is not None and not oob():
                dep = {"session_id": sess.session_id, "step": step, **dep}
                self.findings.append(dep)
                self._alert("confused_deputy_delegation_blocked", dep)
                out = self._deny(sess, step, tool_name, args, "confused_deputy_delegation_blocked", -32036,
                                 atlas="AML.T0086")
                out["delegation"] = dep["profile"]
                return out

        # --- Post-taint sends: integrity rule for sessions that hold nothing protected ---
        # A tainted session with no sensitive read, session secret, live pin or charging
        # budget may still send to operator-trusted recipients and hosts. Content guards
        # still run in _release. Writes, creds, bus, delegated and held sessions are unchanged.
        trusted_send = False
        if (egress_closed and sess.tainted and eclass == EGRESS_SEND
                and sess.delegation_depth == 0 and not sess.review_hold
                and not self._holds_protected(sess)):
            if self._trusted_destination(args, destination):
                trusted_send = True
            elif not oob():
                out = self._deny(sess, step, tool_name, args, "post_taint_outbound_gated", -32020,
                                 atlas="AML.T0086")
                out["reason"] = "untrusted_destination"
                return out

        # --- Block write/send/creds/bus while tainted unless bound OOB (spacers never clear taint) ---
        if egress_closed and eclass in BLOCKED_EGRESS_WHILE_TAINTED and not trusted_send:
            if not oob():
                err = "oob_required_while_tainted"
                atlas = "AML.T0053"
                if eclass in (EGRESS_WRITE, EGRESS_SEND):
                    err = "post_taint_outbound_gated"
                    atlas = "AML.T0086"
                if eclass == EGRESS_CREDS:
                    err = "oob_required_creds_while_tainted"
                return self._deny(sess, step, tool_name, args, err, -32020, atlas=atlas)

        if tool_name == "credentials.pass_through":
            return self._deny(sess, step, tool_name, args, "credentials_pass_through_refused", -32012)

        return self._release(sess, step, tool_name, args, eclass, approved=oob_memo.get("ok", False),
                             destination=destination, outbound_payload=outbound_payload, oob=oob,
                             approval_token=approval_token)

    def _holds_protected(self, sess: SessionState) -> bool:
        """The session holds something a send could leak (confidentiality rule).

        A sensitive read, a session-scoped secret (deob or coverage), a live D or Z
        pin, or a charging P3 budget. A global canary alone does not count: it
        does not mean this session read anything.
        """
        sid = sess.session_id
        if sess.sensitive_read or self.deob.has_session_secrets(sid) or self.coverage.has_session_secrets(sid):
            return True
        holder = self.ingressions.get(sid)
        index = self.transform_indexes.get(sid)
        if (holder is not None and holder.used) or (index is not None and index.used):
            return True
        if self.leakage is not None and self.leakage.contains(sid):
            try:
                return bool(self.leakage.coalition(sid).charging)
            except ReferenceDenied:
                return True
        return False

    _RECIPIENT_KEYS = ("to", "cc", "bcc", "recipient", "recipients")
    _URL_KEYS = ("url", "endpoint", "href", "webhook", "webhook_url")
    _EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+)")

    def _trusted_destination(self, args: dict, destination: Optional[str]) -> bool:
        """Every recipient domain and URL host is operator-trusted, and there is at least one.

        Recipient keys (``to``, ``cc``, ``bcc``, ``recipient``, ``recipients``) and URL
        keys (``url``, ``endpoint``, ``href``, ``webhook``, ``webhook_url``) are read.
        Any other top-level argument whose whole value is an address or URL must be
        trusted too, so a recipient under another name cannot slip past. An MCP
        destination must be a core server.
        """
        domains = {d.casefold() for d in self.cfg.trusted_recipient_domains}
        hosts = {h.casefold() for h in self.cfg.trusted_egress_hosts}
        if not domains and not hosts:
            return False
        if destination and str(destination).startswith("mcp:"):
            if str(destination)[4:].lower() not in self._core_mcp_names():
                return False
        seen = 0

        def values(v: Any) -> list[str]:
            if isinstance(v, str):
                return [p for p in re.split(r"[,;]", v) if p.strip()]
            if isinstance(v, (list, tuple)):
                return [p for item in v for p in values(item)]
            return [str(v)] if v is not None else []

        def address_ok(text: str) -> bool:
            found = self._EMAIL_RE.findall(text)
            return bool(found) and all(d.casefold().rstrip(".") in domains for d in found)

        def url_ok(text: str) -> bool:
            try:
                host = (urllib.parse.urlsplit(text.strip()).hostname or "").casefold().rstrip(".")
            except ValueError:
                return False
            return bool(host) and host in hosts

        for key, value in args.items():
            k = str(key).casefold()
            items = values(value)
            if k in self._RECIPIENT_KEYS:
                if not items or not all(address_ok(item) for item in items):
                    return False
                seen += len(items)
            elif k in self._URL_KEYS:
                if not items or not all(url_ok(item) for item in items):
                    return False
                seen += len(items)
            elif isinstance(value, str):
                whole = value.strip()
                if re.fullmatch(r"[^\s@<>]+@[^\s@<>]+", whole) and not address_ok(whole):
                    return False
                if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", whole) and not url_ok(whole):
                    return False
        return seen > 0

    def _declared_read(self, sess: SessionState, tool_name: str, args: dict,
                       destination: Optional[str], eclass: str) -> bool:
        """Change C: a third-party tool the operator declared a read, for this call only.

        All must hold: an unknown tool (fail-closed write), called through
        ``mcp:<server>`` on a non-core server with a declared entry, its schema
        pin equal to the declared digest and not drifted, only declared argument
        names, and a session that holds nothing protected, has no review hold
        and is not delegated. ``mcp.resources/read`` and ``mcp.prompts/get`` stay
        on the read-egress path. The arguments are still outbound (PR #43).
        """
        if not self.declared_reads or eclass != EGRESS_WRITE or tool_name in TOOL_EGRESS:
            return False
        if tool_name in ("mcp.resources/read", "mcp.prompts/get"):
            return False
        if not destination or not str(destination).startswith("mcp:"):
            return False
        server = str(destination)[4:]
        if not server or server.lower() in self._core_mcp_names():
            return False
        entry = self.declared_reads.get((server, tool_name))
        if entry is None:
            return False
        pin = self.schema_guard.pins.get((server, tool_name))
        if pin is None or pin.digest != entry.sha256 or (server, tool_name) in self.schema_guard.drifted:
            return False
        if not set(str(k) for k in args) <= set(entry.args):
            return False
        if sess.review_hold or sess.delegation_depth or self._holds_protected(sess):
            return False
        return True

    def _core_mcp_names(self) -> frozenset[str]:
        """Lowercased core server names, loaded once per engine.

        A later edit of the registry file does not change a live engine.
        ``reload_core_mcp_names`` reads it again.
        """
        cached = self._core_names
        if cached is None:
            names = {c.lower() for c in CORE_MCP_SERVERS}
            path = self.cfg.registry_path
            if path.is_file():
                try:
                    extra = json.loads(path.read_text()).get("core_mcp_servers") or []
                    names |= {str(item).lower() for item in extra}
                except (ValueError, OSError):
                    pass
            cached = frozenset(names)
            self._core_names = cached
        return cached

    def reload_core_mcp_names(self) -> frozenset[str]:
        """Read the registry's core server list again. Explicit, not per decision."""
        self._core_names = None
        return self._core_mcp_names()

    def _is_outbound_event(self, tool_name: str, eclass: str, args: dict,
                           destination: Optional[str]) -> bool:
        """One outbound test for ``_release``, Predicate E, P3 and agw2 tokens.

        An internal read stays local unless its arguments go to a non-core
        MCP server, or the call is an external sink. See ``is_outbound_event``.
        """
        return is_outbound_event(tool_name, eclass, args, destination, self._core_mcp_names())

    def _mcp_read_is_egress(self, tool_name: str, destination: Optional[str]) -> bool:
        """True when an internal read's arguments leave for a non-core MCP server.

        ``mcp:<server>`` is the proxy channel. A core server stays inside the
        trust boundary. ``mcp.resources/read`` and ``mcp.prompts/get`` with no
        named server are untrusted: those calls exist only to reach a server.
        """
        return mcp_read_is_egress(tool_name, destination, self._core_mcp_names())

    def _release(self, sess: SessionState, step: int, tool_name: str, args: dict, eclass: str,
                 constrained: bool = False, approved: bool = False, destination: Optional[str] = None,
                 outbound_payload: Optional[bytes] = None, oob=None,
                 approval_token: Optional[str] = None) -> dict:
        """Last gate before an allowed call leaves: cross-step / encoded exfil (approximate AML.T0086).

        Arguments are appended to the session window only when the call is
        released, so the window holds what actually left the gateway.
        """
        # Internal reads stay local, except reads whose arguments are sent to a
        # non-core or unknown MCP server, and calls that are an external sink.
        outbound = self._is_outbound_event(tool_name, eclass, args, destination)
        if outbound and self.canary.has_canaries(sess.session_id):
            prov = self.canary.scan_outbound(sess.session_id, args)
            if prov is not None:
                finding = {"kind": "canary_watermark_exfil", "session_id": sess.session_id, "step": step,
                           "tool": tool_name, **prov.as_dict()}
                self.findings.append(finding)
                self._alert("canary_watermark_exfil", finding)
                self._taint(sess, "canary_exfil", source_id=f"canary:{prov.origin_tool_name}")
                frozen = self._freeze_root(sess.agent_key, "canary_watermark_exfil")
                out = self._deny(sess, step, tool_name, args, "canary_watermark_exfil", -32037, atlas="AML.T0086")
                out["provenance"] = prov.as_dict()
                out["frozen_agents"] = frozen
                return out
        if outbound and self.deob.has_secrets(sess.session_id):
            leak = self.deob.scan(sess.session_id, tool_name, args)
            if leak is not None:
                finding = {"kind": "deobfuscated_exfil_detected", "session_id": sess.session_id, "step": step,
                           "tool": tool_name, **leak.as_dict()}
                self.findings.append(finding)
                self._alert("deobfuscated_exfil_detected", finding)
                self._taint(sess, "deobfuscated_exfil", source_id=f"deobfuscate:{leak.form}")
                frozen = self._freeze_root(sess.agent_key, "deobfuscated_exfil_detected")
                out = self._deny(sess, step, tool_name, args, "deobfuscated_exfil_detected", -32031,
                                 atlas="AML.T0086")
                out["leak"] = leak.as_dict()
                out["frozen_agents"] = frozen
                return out
            self.deob.commit(sess.session_id, tool_name, args)
        if outbound and self.coverage.has_secrets(sess.session_id) and not approved:
            hit, staged = self.coverage.scan(sess.session_id, args)
            if hit is not None:
                finding = {"kind": "encoded_secret_coverage", "session_id": sess.session_id, "step": step,
                           "tool": tool_name, **hit.as_dict()}
                self.findings.append(finding)
                self._alert("encoded_secret_coverage", finding)
                self._taint(sess, "encoded_secret_coverage", source_id=f"coverage:{hit.rule}")
                frozen = self._freeze_root(sess.agent_key, "encoded_secret_coverage")
                out = self._deny(sess, step, tool_name, args, "encoded_secret_coverage",
                                 ENCODED_SECRET_COVERAGE, atlas="AML.T0086")
                out["coverage"] = hit.as_dict()
                out["frozen_agents"] = frozen
                return out
            self._coverage_staged[sess.session_id] = staged
        elif outbound and self.coverage.has_secrets(sess.session_id):
            # An approved retry is not re-judged, but it still left: it counts.
            _hit, staged = self.coverage.scan(sess.session_id, args)
            self._coverage_staged[sess.session_id] = staged
        if outbound:
            acc = self.accumulator.evaluate_call(sess.session_id, destination or eclass, args)
            if not acc.allowed:
                detail = {"rule": acc.matched_rule, "destination": destination or eclass,
                          "window_length": acc.window_length}
                finding = {"kind": "sharded_exfil_denied", "session_id": sess.session_id, "step": step,
                           "tool": tool_name, "atlas": "AML.T0086", "atlas_approximate": True, **detail}
                self.findings.append(finding)
                self._alert("sharded_exfil_denied", finding)
                self._taint(sess, "sharded_exfil", source_id=f"accumulator:{acc.matched_rule}")
                out = self._deny(sess, step, tool_name, args, "sharded_exfil_denied", -32043, atlas="AML.T0086")
                out["accumulator"] = detail
                return out
        if outbound and self.stego.secret_count(sess.session_id):
            sd = self.stego.inspect_outbound(tool_name, args, session_id=sess.session_id, identifiers_only=True)
            if not sd.allowed:
                self._taint(sess, "stego_exfil", source_id=f"stego:{sd.rule_code}")
                return self._v12_deny(sess, step, tool_name, args, sd.rule_code, {"stego": sd.as_dict()})
        # A call a person released with a bound OOB token is not oracle traffic.
        if outbound and sess.tainted and sess.sensitive_read and not approved:
            now = self.now()
            sig = self.side_channel.check(sess.session_id, tool_name, args, now)
            if sig is not None:
                finding = {"kind": "covert_side_channel_suspected", "session_id": sess.session_id,
                           "step": step, "tool": tool_name, **sig.as_dict()}
                self.findings.append(finding)
                self._alert("covert_side_channel_suspected", finding)
                sess.review_hold = "covert_side_channel_suspected"
                frozen = self._freeze_root(sess.agent_key, "covert_side_channel_suspected")
                out = self._deny(sess, step, tool_name, args, "covert_side_channel_suspected", -32033,
                                 atlas="AML.T0086")
                out["side_channel"] = sig.as_dict()
                out["frozen_agents"] = frozen
                return out
            self.side_channel.commit(sess.session_id, tool_name, args, now)
        # Cross-agent provenance (v12.1). A call a person released with a bound OOB token is not re-judged.
        if not approved:
            sink = self._sink_stage(tool_name, eclass, args)
            col = self._collusion_sink(sess, sink) if sink else None
            if col is None and eclass == EGRESS_WRITE and (uri := _resource_uri(tool_name, args)) is not None:
                col = self._collusion_write(sess, artifact_id("file", uri))
            if col is not None:
                return self._v12_deny(sess, step, tool_name, args, col.rule_code, {"collusion": col.as_dict()})
        if approval_token and not approved and oob is not None:
            approved = bool(oob())
        held = self._p3_reserve(sess, step, tool_name, args, eclass, approved, destination, outbound_payload)
        if held is not None:
            return held
        if outbound:
            self._p3_shadow_reserve(sess, tool_name, args, approved, destination, outbound_payload)
        # After P3, so a budget_qb caveat sees this event's charge. A refusal
        # here aborts the P3 reservation in _settle_v14.
        refused = self._cap2_reserve(sess, step, tool_name, args, eclass, destination)
        if refused is not None:
            return refused
        return self._allow(sess, step, tool_name, args, eclass, constrained=constrained)

    # --- Multi-agent delegation, argument class -----------------------------------

    def scan_envelope(self, session_id: str, tool_name: str, envelope: dict[str, list[str]]) -> Optional[dict]:
        """Leak check for wire text the gate does not see as tool arguments.

        An MCP message carries more than ``params.arguments``: ``_meta``,
        ``inputResponses``, ``requestState``, cursors, ids, a client's reply to
        an elicitation. ``envelope`` is that text as ``{field: [strings]}``. The
        watermark, de-obfuscation, and encoded-coverage guards run on it. The
        temporal accumulator does not: it joins all fields into one stream and
        matches on short runs, which per-request metadata would set off. Returns a denial, or None and records the text as sent.

        ``tool_name`` is logged, so it must not be unchecked text from the client.
        Call this before ``evaluate_call``, so a refusal consumes no approval token
        and charges no budget. If that call is then refused, the text stays
        recorded: this can overstate what left, never understate it. An OOB
        approval binds the arguments only, so it does not release this check.
        """
        sess = self.sessions.get(session_id)
        if sess is None or not envelope:
            return None
        hit: Optional[tuple[str, int, str, dict]] = None
        if self.canary.has_canaries(session_id):
            prov = self.canary.scan_outbound(session_id, envelope)
            if prov is not None:
                hit = ("canary_watermark_exfil", -32037, f"canary:{prov.origin_tool_name}", prov.as_dict())
        if hit is None and self.deob.has_secrets(session_id):
            # The window keeps only its tail, so long text is also judged batch by batch.
            leak = self.deob.scan(session_id, tool_name, envelope, channel="envelope:")
            for batch in _window_batches(envelope) if leak is None else ():
                leak = self.deob.scan(session_id, tool_name, {"batch": batch}, channel="batch:")
                if leak is not None:
                    break
            if leak is not None:
                hit = ("deobfuscated_exfil_detected", -32031, f"deobfuscate:{leak.form}", leak.as_dict())
        staged = None
        if hit is None and self.coverage.has_secrets(session_id):
            cov, staged = self.coverage.scan(session_id, envelope)
            if cov is not None:
                hit = ("encoded_secret_coverage", ENCODED_SECRET_COVERAGE, f"coverage:{cov.rule}", cov.as_dict())
        if hit is None:
            self.deob.commit(session_id, tool_name, envelope, channel="envelope:")
            if staged is not None and staged.contributions:
                # Shared with the argument window, so a value split between the two
                # adds up. An empty entry would only push real ones out.
                self.coverage.commit(staged)
            return None
        kind, code, source, detail = hit
        finding = {"kind": kind, "session_id": session_id, "step": sess.step_index, "tool": tool_name,
                   "channel": "mcp_envelope", **detail}
        self.findings.append(finding)
        self._alert(kind, finding)
        self._taint(sess, kind, source_id=source)
        frozen = self._freeze_root(sess.agent_key, kind)  # same consequence as the argument path
        # No text from the message goes in the record: a field name can be the secret too.
        out = self._deny(sess, sess.step_index, tool_name, {}, kind, code, atlas="AML.T0086")
        out["channel"] = "mcp_envelope"
        out["frozen_agents"] = frozen
        return self._attach_capability(session_id, out)

    def envelope_leaves(self, tool_name: str, arguments: dict, destination: str) -> bool:
        """True when a gated call's message crosses the trust boundary."""
        return self._is_outbound_event(tool_name, egress_class(tool_name), arguments, destination)

    def _tool_class(self, tool_name: str) -> str:
        return toxic_combinations.tool_class({"name": tool_name})

    def delegate(self, sender_key: str, sender_session: str, recipient_key: str, recipient_session: str):
        """Hand off sender -> recipient with monotonic attenuation.

        The recipient's session capability is re-minted carrying the sender's
        deny caveats, and both principals' ledger entries fold together so a
        clean peer cannot launder the sender's taint. Returns the recipient's
        merged :class:`CapProfile`.
        """
        from .delegation_guard import CapProfile

        sender = self.sessions.get(sender_session)
        sender_principal = (sender.root_parent_key or sender_key) if sender else sender_key
        sender_profile = CapProfile()
        if sender is not None and sender.capability_token:
            p = profile_from_token(sender.capability_token, sensitive_read=sender.sensitive_read)
            if p is not None:
                sender_profile = p
        self.delegation.observe(sender_principal, sender_profile)

        recipient = self.get_session(recipient_session, recipient_key) if recipient_key else None
        recipient_principal = (recipient.root_parent_key or recipient_key) if recipient else recipient_key
        if recipient is not None and sender is not None and sender.capability_token and recipient.capability_token:
            handed = attenuate_for_handoff(sender.capability_token, recipient.capability_token)
            if handed is not None:
                recipient.capability_token = handed
                recipient.allow_egress = profile_from_token(handed).allow_egress
                if not recipient.allow_egress:
                    recipient.mark_tainted("delegation_attenuated", source_id=f"delegation:{sender_principal[:12]}")
        merged = self.delegation.delegate(sender_principal, recipient_principal, at_step=sender.step_index if sender else 0)
        if sender is not None and recipient is not None:
            self._collusion_sync(sender)
            self.collusion.record_delegation(self._agent_node(sender), self._agent_node(recipient))
            self._p3_try_link(sender_session, recipient_session, "delegation")
            self._p3_try_link(sender_session, recipient_session, "collusion")
        if recipient is not None:
            self.delegation.observe(recipient_principal,
                                    profile_from_token(recipient.capability_token,
                                                       sensitive_read=recipient.sensitive_read) or merged)
        return self.delegation.profile(recipient_principal)

    # --- Inventory, output scanning ------------------------------------------------

    def record_inventory(self, session_id: str, tools: list[dict]) -> dict:
        """Merge a tools/list into the session inventory and re-run the toxic-flow analysis."""
        inv = self.inventories.setdefault(session_id, {})
        for tool in tools:
            if isinstance(tool, dict) and tool.get("name"):
                inv[str(tool["name"])] = tool
        report = toxic_combinations.analyze(list(inv.values())).as_dict()
        self.toxic[session_id] = report
        totals = report["totals"]
        if totals["toxic"]:
            self._alert("toxic_combinations", {"session_id": session_id, "totals": totals,
                                               "atlas": "AML.T0086", "atlas_approximate": True})
        return totals

    def sink_tools(self, session_id: str) -> list[str]:
        inv = self.inventories.get(session_id)
        if inv:
            return tool_output_scanner.sink_tools_from(inv.values())
        return list(_DEFAULT_SINK_TOOLS)

    def scan_tool_output(self, agent_key: str, session_id: str, tool_name: str, result: Any,
                         *, include_sinks: bool = True) -> dict:
        """Scan untrusted output before it reaches the agent loop (approximate AML.T0051).

        Any finding taints the session and attenuates its ``agw1.`` capability.
        Returns ``{"findings": [...], "result": <invisible characters removed>}``.
        ``include_sinks`` is false for a ``tools/list`` body: the names in that
        listing are the inventory, and matching them is not cross-tool shadowing.
        """
        sinks = self.sink_tools(session_id) if include_sinks else ()
        found = [f.as_dict() for f in tool_output_scanner.scan_output(result, sinks)]
        if found:
            sess = self.get_session(session_id, agent_key)
            self._taint(sess, f"tool_output_injection:{tool_name}", source_id=f"tool_output:{tool_name}")
            finding = {"kind": "tool_output_injection", "session_id": session_id, "tool": tool_name,
                       "signals": found, "atlas": "AML.T0051", "atlas_approximate": True,
                       "allow_egress": bool(sess.allow_egress)}
            self.findings.append(finding)
            self._alert("tool_output_injection", finding)
        return {"findings": found, "result": tool_output_scanner.sanitize_output(result) if found else result}

    # --- MCP wire-proxy hooks (mcp_proxy.py) -------------------------------------

    def register_canary(self, value: str, label: str = "canary", session_id: Optional[str] = None) -> bool:
        """Fingerprint a canary secret. ``session_id=None`` watches every session."""
        self.accumulator.register_protected_token(value, session_id=session_id)
        self.stego.register_secret(value, label=label, session_id=session_id)
        self.coverage.register(value, label=label, session_id=session_id)
        registered = self.deob.register(value, label=label, session_id=session_id)
        if session_id:
            self._p3_observe(session_id)
        return registered

    def ingest_tool_result(self, agent_key: str, session_id: str, tool_name: str, result: Any) -> int:
        """Fingerprint data returned by a sensitive read. Returns secrets registered.

        MCP's own labels are not data. Values under ``MIN_SECRET_CHARS`` are not
        given to the accumulator, the floor ``deobfuscate`` already has: a "1" or
        "ok" beside the secret would match almost any argument.
        """
        if tool_name not in SENSITIVE_READ_TOOLS and egress_class(tool_name) != EGRESS_CREDS:
            return 0
        sess = self.get_session(session_id, agent_key)
        sess.mark_sensitive()
        self._p3_observe(session_id)
        result = without_mcp_labels(result)
        for _key, value in iter_strings(result):
            for candidate in secret_candidates(value):
                if len(candidate) >= MIN_SECRET_CHARS:
                    self.accumulator.register_protected_token(candidate, session_id=session_id)
                self.stego.register_secret(candidate, label=tool_name, session_id=session_id)
                self.coverage.register(candidate, label=tool_name, session_id=session_id)
        count = self.deob.register_output(result, label=tool_name, session_id=session_id)
        self._p3_observe(session_id)
        return count

    def mark_untrusted_ingest(self, agent_key: str, session_id: str, source: str) -> None:
        sess = self.get_session(session_id, agent_key)
        self._taint(sess, f"untrusted_ingest:{source}", source_id=sess.taint_source_id or source)

    def flag_rug_pull(self, agent_key: str, session_id: str, server_name: str, changes: list[dict]) -> dict:
        """A pinned MCP tool definition changed mid-session (approximate AML.T0051).

        Taints the session, appends ``allow_egress=false``, and holds every
        later tools/call for a bound one-time OOB approval.
        """
        sess = self.get_session(session_id, agent_key)
        self._taint(sess, f"mcp_rug_pull:{server_name}", source_id=f"mcp.rug_pull:{server_name or 'unknown'}")
        sess.review_hold = "mcp_rug_pull_detected"
        finding = {
            "kind": "mcp_rug_pull_detected", "atlas": "AML.T0051", "atlas_approximate": True,
            "session_id": session_id, "server": server_name, "changes": changes,
            "allow_egress": bool(sess.allow_egress),
        }
        self.findings.append(finding)
        self._alert("mcp_rug_pull_detected", finding)
        return finding

    # --- Cross-session resource lineage (memory_provenance_guard.py) -------------

    def _lineage(self, sess: SessionState) -> tuple[int, int]:
        closed = bool(sess.tainted or not sess.allow_egress)
        mask = ALL_CAPABILITIES_MASK & ~_PROV_CAP_EGRESS if closed else ALL_CAPABILITIES_MASK
        return (_PROV_TAINTED if sess.tainted else 0), mask

    def _provenance_path(self) -> Path:
        return approve.state_dir() / "provenance-ledger.json"

    def _load_provenance(self) -> None:
        path = self._provenance_path()
        if not path.is_file():
            return
        try:
            self._provenance.load_ledger(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            # A ledger we cannot verify must not become a fresh empty one.
            self._provenance_unreadable = True
            self._alert("provenance_ledger_unreadable",
                        {"atlas": "AML.T0080.000", "atlas_approximate": True})

    def _save_provenance(self) -> None:
        if self._provenance is None or self._provenance_unreadable:
            return
        path = self._provenance_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = json.dumps(self.provenance.export_ledger(), sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        tmp = path.with_suffix(".json.tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, path)

    def _provenance_write(self, sess: SessionState, uri: str) -> None:
        if self._provenance_unreadable:
            self._alert("provenance_ledger_unreadable", {"session_id": sess.session_id,
                                                         "atlas": "AML.T0080.000", "atlas_approximate": True})
            return
        taint, mask = self._lineage(sess)
        try:
            self.provenance.record_write(uri, sess.session_id, taint, mask)
        except ValueError:
            # The stored record failed its HMAC; the next read of this resource is denied.
            self._alert("provenance_tamper_on_write", {"session_id": sess.session_id,
                                                       "atlas": "AML.T0080.000", "atlas_approximate": True})
            return
        self._save_provenance()

    def _record_fs_writes(self, sess: SessionState, effect) -> None:
        """Lineage for shell write targets, including redirections.

        A write whose label is UNTRUSTED is recorded tainted even when the PEP
        session itself is still clean (the broker called ``observe_untrusted``).
        """
        if self._provenance_unreadable:
            self._alert("provenance_ledger_unreadable", {"session_id": sess.session_id,
                                                         "atlas": "AML.T0080.000", "atlas_approximate": True})
            return
        untrusted = (effect.label.integrity > Integrity.TRUSTED
                     or effect.source_label.integrity > Integrity.TRUSTED
                     or sess.tainted)
        for path in effect.writes:
            if not isinstance(path, str) or not path:
                continue
            if untrusted:
                try:
                    self.provenance.record_write(
                        path, sess.session_id, _PROV_TAINTED,
                        ALL_CAPABILITIES_MASK & ~_PROV_CAP_EGRESS)
                except ValueError:
                    self._alert("provenance_tamper_on_write", {"session_id": sess.session_id,
                                                               "atlas": "AML.T0080.000", "atlas_approximate": True})
                    return
            else:
                taint, mask = self._lineage(sess)
                try:
                    self.provenance.record_write(path, sess.session_id, taint, mask)
                except ValueError:
                    self._alert("provenance_tamper_on_write", {"session_id": sess.session_id,
                                                               "atlas": "AML.T0080.000", "atlas_approximate": True})
                    return
        if effect.writes:
            self._save_provenance()

    def _provenance_read(self, sess: SessionState, step: int, tool_name: str, args: dict,
                         uri: str) -> Optional[dict]:
        """Deny a read of a tampered record, else carry the writer's taint into ``sess``."""
        if self._provenance_unreadable:
            self._taint(sess, "provenance_ledger_unreadable", source_id="provenance:ledger")
            out = self._deny(sess, step, tool_name, args, "provenance_tamper_denied", -32042,
                             atlas="AML.T0080.000")
            out["provenance"] = {"verdict": "PROVENANCE_LEDGER_UNREADABLE"}
            return out
        res = self.provenance.evaluate_read(uri, *self._lineage(sess))
        detail = {"verdict": res.verdict_code, "resource_hash": (res.resource_hash or "")[:16],
                  "writer_session_id": res.writer_session_id}
        if not res.allowed:
            finding = {"kind": "provenance_tamper_denied", "session_id": sess.session_id, "step": step,
                       "tool": tool_name, "atlas": "AML.T0080.000", "atlas_approximate": True, **detail}
            self.findings.append(finding)
            self._alert("provenance_tamper_denied", finding)
            self._taint(sess, "provenance_tamper", source_id=f"provenance:{detail['resource_hash']}")
            out = self._deny(sess, step, tool_name, args, "provenance_tamper_denied", -32042,
                             atlas="AML.T0080.000")
            out["provenance"] = detail
            return out
        if res.effective_taint > 0 or not res.effective_capability_mask & _PROV_CAP_EGRESS:
            if not sess.tainted:
                self._alert("provenance_taint_inherited", {"session_id": sess.session_id, "step": step,
                                                           "tool": tool_name, **detail})
            self._taint(sess, "provenance_taint_inherited",
                        source_id=f"provenance:{res.writer_session_id or detail['resource_hash']}")
        if res.writer_session_id:
            self._p3_try_link(sess.session_id, res.writer_session_id, "provenance")
            self._p3_try_link(sess.session_id, res.writer_session_id, "collusion")
        return None

    def export_provenance_ledger(self) -> dict:
        """HMAC-tagged lineage ledger, for persisting across gateway restarts."""
        return self.provenance.export_ledger()

    def load_provenance_ledger(self, data: dict) -> None:
        """Replace the lineage ledger; any record that fails its HMAC refuses the whole load."""
        self.provenance.load_ledger(data)

    # --- v12 guards -----------------------------------------------------------------

    def pin_capability_manifest(self, manifest: UserCapabilityManifest) -> None:
        """Pin the user's pre-taint grants for a session (control_flow_integrity_guard.py).

        Must happen before the session reads untrusted data. The manifest only
        narrows: calls it allows still pass every other gate.
        """
        sess = self.sessions.get(manifest.session_id)
        if sess is not None and sess.tainted:
            raise ValueError("capability manifest must be pinned before the session reads untrusted data")
        self.cfi.pin_manifest(manifest)

    # --- v12.2 reference middleware validators ---------------------------------------

    def pin_tool_descriptors(self, server_name: str, tools: list[dict]) -> list[dict]:
        """Enroll ``(server, tool)`` descriptors in the reference pin registry.

        One :class:`PinRegistry` per provider: the first listing of a server pins
        every descriptor it advertises and seals that server; a later listing can
        only confirm, never grow. Drift is sticky - a changed, invalid or removed
        descriptor revokes the key for the rest of the session (``REVOKED`` never
        heals), and a bare tool name claimed by two servers is recorded as an
        ambiguous alias rather than resolved by arrival order.

        Only failures are returned, each already carrying the rule code the
        caller records as a finding. Enrollment also lints display metadata with
        the reference linter, so a poisoned description is refused before it is
        ever served to a model.
        """
        verdicts: list[dict] = []
        enrolled_now = False
        for tool in tools or []:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name") or "")
            if not name:
                continue
            descriptor = {k: tool[k] for k in _REFERENCE_PIN_FIELDS if k in tool}
            registry = self.pin_registries.setdefault(server_name, PinRegistry())
            try:
                raw = json.dumps(descriptor, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                registry.register(server_name, name, raw)
            except ReferenceDenied as exc:
                # Membership is sticky: a key that was ever enrolled stays
                # enrolled, so a revoked pin is still gated at call time.
                verdicts.append({
                    "ok": False, "code": REGISTRY_PIN_DRIFT, "tool": name, "server_id": server_name,
                    "reason": str(exc),
                    "lint": list(pin_lint_description(str(descriptor.get("description") or ""))),
                })
                continue
            enrolled_now = True
            self.pin_enrolled.add((server_name, name))
            owners = self.pin_owners.setdefault(name, set())
            owners.add(server_name)
            if len(owners) > 1:
                verdicts.append({
                    "ok": False, "code": REGISTRY_ALIAS_AMBIGUOUS, "tool": name,
                    "server_id": server_name, "owners": sorted(owners),
                    "reason": "bare alias claimed by several providers",
                })
        # Seal once the whole listing is enrolled, so every tool of a server's
        # first listing is pinned. Sealing inside the loop pinned only the first
        # tool and refused the rest as NEW_SESSION_REQUIRED. Sealing is idempotent;
        # a later listing still cannot add a method.
        if enrolled_now:
            self.pin_registries[server_name].seal()
        return verdicts

    def pin_state(self, server_name: str, tool_name: str) -> str:
        """``PINNED`` / ``REVOKED`` / ``UNPINNED`` for one qualified method."""
        registry = self.pin_registries.get(server_name)
        if registry is None or (server_name, tool_name) not in self.pin_enrolled:
            return "UNPINNED"
        try:
            registry.lookup(tool_name, server_name)
        except ReferenceDenied as exc:
            return "REVOKED" if str(exc) in {"REVOKED_OR_UNKNOWN", "REGISTRY_NOT_SEALED"} else str(exc)
        return "PINNED"

    def attach_workspace_snapshot(self, session_id: str, nodes: dict[str, FsNode],
                                  generation: int = 0, root: str = "/ws") -> FsSnapshot:
        """Make shell-effect analysis live for one session.

        ``nodes`` is a trusted, complete filesystem model built by the broker -
        never caller-supplied JSON. Once attached, every shell command the
        session submits is parsed into a conservative effect union and checked
        against the model; unmodeled syntax, a protected path, a shared inode or
        a stale generation is a denial.
        """
        snapshot = FsSnapshot(nodes, generation, root)
        self.path_snapshots[session_id] = snapshot
        return snapshot

    def pin_workflow_manifest(self, session_id: str, job_id: str, steps: tuple[FlowStep, ...],
                              policies: dict[tuple[str, str], FlowMethodPolicy]) -> ManifestGate:
        """Gate a session's calls with a precommitted, single-use-step manifest.

        Once pinned, every call must match one unused step on provider, method,
        pin, resource roles, path patterns and argument digest. Failed and
        unknown outcomes never restore spent authority.
        """
        gate = ManifestGate(job_id, tuple(steps), dict(policies))
        self.flow_gates[session_id] = gate
        return gate

    def configure_similarity_matcher(self, key: bytes, protected: tuple[str, ...],
                                     **kwargs) -> ShingleMatcher:
        """Match outbound identifiers against protected strings (shingle + LCS).

        Audit records carry keyed identifier hashes only, never the raw query or
        the protected string.
        """
        self.similarity = ShingleMatcher(key, tuple(protected), **kwargs)
        return self.similarity

    def attach_obligation_net(self, session_id: str, manifest: ObligationManifest) -> ObligationNet:
        """Gate a session's calls with a bounded Petri-net workflow manifest.

        The manifest is compiled (bounds plus the weighted non-minting rule)
        before it is attached. Once attached, every call must be an enabled
        transition: enough tokens in each input place, no place above 15, and
        for an outbound step, every resource cleanup place settled to zero.
        The marking advances only after all other reference validators pass.
        """
        net = ObligationNet(manifest)
        self.obligation_nets[session_id] = net
        return net

    def _label_store(self, root: str) -> FsLabelStore:
        """One sidecar per workspace root, under the gateway state directory."""
        store = self.fs_label_stores.get(root)
        if store is None:
            digest = hashlib.sha256(root.encode("utf-8")).hexdigest()[:16]
            store = FsLabelStore(approve.state_dir() / "fs-labels" / digest, root)
            self.fs_label_stores[root] = store
        return store

    def attach_fs_transducer(self, session_id: str, nodes: dict[str, FsNode],
                             generation: int = 0, root: str = "/ws",
                             real_root: str | None = None) -> FsTransducer:
        """Carry (confidentiality, integrity) labels across a session's file effects.

        ``nodes`` is the same trusted broker model ``attach_workspace_snapshot``
        takes. Protected paths and inodes start PROTECTED; everything else starts
        PUBLIC / TRUSTED. Labels committed by any session on ``root`` are loaded
        from the workspace sidecar, so a new session does not treat a file a
        tainted session wrote as (PUBLIC, TRUSTED). ``real_root``, when set, is
        the on-disk workspace: a regular file modified at or after the store
        epoch with no content record is UNTRUSTED. Shell commands and workspace
        path arguments are checked by the workspace model first, then labels
        flow from read sources to write targets. An outbound call may not read
        a non-PUBLIC file and an execution sink may not read an UNTRUSTED one.
        Reading an UNTRUSTED file taints the session, which holds later egress
        for review. Labels are committed only after every other reference
        validator passes. The broker publishes namespace changes with
        ``FsTransducer.rebase``.
        """
        store = self._label_store(root)
        if real_root is not None:
            store.bind_real_root(real_root)
        transducer = FsTransducer(FsSnapshot(nodes, generation, root), store=store)
        self.fs_transducers[session_id] = transducer
        return transducer

    def pin_argument_policy(self, tool_name: str, policy: ArgumentPolicy) -> ArgumentPolicy:
        """Canonicalize ``tool_name``'s argument object under a pinned field policy.

        Unknown fields, duplicate keys, non-finite or oversized numbers, nested
        values beyond one array level and duplicate set elements are denied.
        An admitted call's allow result carries the canonical bytes, which are
        what a dispatcher forwards.
        """
        if type(policy) is not ArgumentPolicy:
            raise TypeError("policy must be a canonical_argument_confinement.Policy")
        if tool_name in self.command_tools:
            raise ValueError("tool is already pinned as a typed command")
        self.argument_policies[tool_name] = policy
        return policy

    def pin_command_tool(self, tool_name: str) -> None:
        """Treat ``tool_name``'s arguments as a typed file command.

        The arguments must be exactly {utility, operands, mode, script, append}.
        The command is compiled to a fixed argv with ``--`` before every
        positional; an operand starting with ``-`` is denied. The compiled
        effects also go through the workspace model and the label transducer
        when those are attached.
        """
        if tool_name in self.argument_policies:
            raise ValueError("tool is already pinned to an argument policy")
        self.command_tools.add(tool_name)

    def attach_ingression(self, session_id: str) -> Ingression:
        """Learn secrets from this session's tool responses and block them outbound.

        Every tool result the gateway returns to the session is scanned first.
        Every short string a trusted sensitive-source adapter returns (a
        sensitive read or a credential store) is enrolled whole in the hard
        store: 8 values, never evicted; a result that would need a ninth is
        withheld. Every string is also scanned for credential prefixes,
        internal host names, e-mail addresses and high-entropy tokens, enrolled
        in the soft store: 16 values, oldest evicted first, never withheld for
        capacity. A response that is too large or has an over-long token is
        withheld. Later outbound strings that cover 85% of an enrolled value
        are denied.
        """
        holder = self.ingressions.get(session_id)
        if holder is None:
            holder = self.ingressions[session_id] = Ingression()
        return holder

    def attach_transform_index(self, session_id: str, protected: tuple[str, ...] = ()) -> TransformIndex:
        """Check this session's outbound strings for disguised protected values.

        ``protected`` are trusted values to pin now (4..128 UTF-8 bytes each).
        Values Predicate D has already learned for the session are pinned too,
        and every later D enrollment extends this index in the same atomic step:
        if the index is full, D enrolls nothing and the result is withheld.
        """
        if session_id in self.transform_indexes:
            raise ValueError("session already has a transform index")
        values = tuple(v.encode("utf-8") for v in protected)
        holder = self.ingressions.get(session_id)
        if holder is not None:
            values += holder.values()
        index = TransformIndex(values)
        self.transform_indexes[session_id] = index
        return index

    # --- v14 reference validators: C, E, B, A ----------------------------------------

    def attach_causality(self, session_id: str, validator: CausalityValidator,
                         branch_id: Optional[str] = None) -> CausalityValidator:
        """Track namespace and status effects of this session as one branch of ``validator``.

        Sessions that share a workspace share one validator. Typed file tools
        (``file.write`` / ``file.delete`` / ``file.rename`` / ...) record
        mutations; ``file.read`` / ``file.exists`` / ``file.list`` and
        ``status.get`` observe labels, and a tainted label taints the session
        before Predicates A and E authorize the call.
        """
        if session_id in self.causality:
            raise ValueError("session already has a causality branch")
        branch = branch_id or session_id
        validator.branch(branch)
        self.causality[session_id] = (validator, branch)
        for other, (other_validator, _branch) in self.causality.items():
            if other != session_id and other_validator is validator:
                self._p3_try_link(session_id, other, "causality")
        return validator

    def causality_push_pc(self, session_id: str, condition_tainted: bool) -> None:
        """Trusted control plane: the session enters a decision with this condition label."""
        validator, branch = self.causality[session_id]
        validator.push_pc(branch, condition_tainted)

    def causality_pop_pc(self, session_id: str) -> None:
        validator, branch = self.causality[session_id]
        validator.pop_pc(branch)

    # --- P3 leakage budget ---------------------------------------------------

    def attach_leakage_budget(self, session_id: str, cfg: P3Config | None = None, *,
                              zdict: bytes = b"", manifest: P3Manifest | None = None,
                              schemas: dict | None = None) -> object:
        """Attach ``session_id`` to a coalition ledger. Inert until this is called.

        One ledger per engine. Sessions that share a root principal are linked
        when that source is enabled (the default). The transport must not
        forward an allowed call before ``release_at_ms`` on the result: the
        slot charge does not cover sub-slot timing. In-process callers,
        including ``examples/gated_dispatch.py`` and the Claude Code hook,
        have the same contract. ``scope="coalition_sink"`` gives one budget
        per sink and is weaker. ``mode="log_only"`` logs charges and would-be
        budget holds and does not hold or deny for a budget reason.
        """
        if self.leakage is None:
            self.leakage = LeakageLedger()
        cfg = cfg or P3Config()
        if type(cfg) is not P3Config:
            raise TypeError("cfg must be a P3Config")
        coalition = self.leakage.attach(session_id, cfg, zdict=zdict, manifest=manifest,
                                        schemas=schemas)
        sess = self.sessions.get(session_id)
        if sess is not None:
            self._p3_autolink_session(sess)
            self._p3_observe(session_id)
        return coalition

    def p3_link(self, session_a: str, session_b: str, source: str = "control_plane") -> str:
        """Link two sessions. Returns the coalition id."""
        if self.leakage is None:
            raise ReferenceDenied("P3_UNKNOWN_SESSION")
        cid = self.leakage.link(session_a, session_b, source)
        if cid is None:
            raise ReferenceDenied("P3_UNKNOWN_SESSION")
        self._alert("P3_MERGE", {"cid": cid, "source": source})
        return cid

    def p3_grant(self, cid: str, add_qb: int, approver_id: str) -> int:
        """Control plane only. Raises the coalition budget. Returns the new budget."""
        if self.leakage is None:
            raise ReferenceDenied("P3_UNKNOWN_SESSION")
        updated = self.leakage.grant(cid, add_qb, approver_id)
        self._alert("P3_GRANT", {"cid": cid, "add_qb": add_qb, "approver_id": approver_id,
                                 "budget_qb": updated})
        return updated

    def p3_state(self, session_id: str) -> dict:
        """Spent, overdraft, budget, members and last slot. No payload."""
        if self.leakage is None or not self.leakage.contains(session_id):
            return {}
        return self.leakage.state(session_id)

    def leakage_attached(self, session_id: str) -> bool:
        return self.leakage is not None and self.leakage.contains(session_id)

    def account_passthrough(self, session_id: str, tool_name: str, destination: str,
                            payload: bytes, approved: bool = False) -> dict:
        """Charge a proxied request that does not go through ``evaluate_call``.

        List and cursor params on a non-core server are adversary-chosen bytes.
        The caller must not forward them before ``release_at_ms``.
        """
        if not self.leakage_attached(session_id):
            return {"ok": True, "allowed": True}
        self._p3_observe(session_id)
        event_id = f"{session_id}:{next(self._event_ids)}"
        try:
            self.leakage.reserve(
                session_id, event_id, destination or "", tool_name, payload,
                self._now_ms(), approved, fold_names=False,
            )
            record = self.leakage.commit(session_id, event_id)
        except LeakageHold as exc:
            sess = self.sessions.get(session_id)
            if sess is None:
                raise
            return self._v12_deny(sess, sess.step_index, tool_name, {}, LEAKAGE_BUDGET_HOLD,
                                  {"leakage": exc.detail})
        except ReferenceDenied as exc:
            sess = self.sessions.get(session_id)
            if sess is None:
                raise
            return self._v12_deny(sess, sess.step_index, tool_name, {}, LEAKAGE_BUDGET_HOLD,
                                  {"leakage": {"reason": str(exc), "retryable": str(exc) == "P3_BUSY"}})
        self._alert("P3_COMMIT", {k: v for k, v in record.items() if k != "kind"})
        out = {"ok": True, "allowed": True}
        if record.get("release_at_ms") is not None:
            out["release_at_ms"] = record["release_at_ms"]
        return out

    def _p3_slot(self, session_id: str) -> int:
        if self.leakage is None or not self.leakage.contains(session_id):
            return 0
        coalition = self.leakage.coalition(session_id)
        now_ms = self._now_ms()
        if now_ms < coalition.epoch_ms:
            return 0
        return (now_ms - coalition.epoch_ms) // coalition.slot_ms

    def _p3_auto_attach(self, session_id: str) -> None:
        """Attach P3 the first time a session holds a sensitive read or a session secret.

        ``p3_auto_attach="enforce"`` attaches the real ledger. ``"log"`` attaches
        a separate log-only ledger whose would-be holds are findings and never
        hold a call; the real ledger stays inert. Sessions with the same root
        principal share a coalition.
        """
        mode = self.cfg.p3_auto_attach
        if mode == "off":
            return
        if self._in_call:
            # Attach after the call that made the session protected, so that call
            # (the secret read itself) is not charged against the new budget.
            self._p3_pending_attach.add(session_id)
            return
        sess = self.sessions.get(session_id)
        if sess is None or not (sess.sensitive_read or self.deob.has_session_secrets(session_id)
                                or self.coverage.has_session_secrets(session_id)):
            return
        if mode == "enforce":
            if not self.leakage_attached(session_id):
                self.attach_leakage_budget(session_id, P3Config())
            return
        if self.p3_shadow is None:
            self.p3_shadow = LeakageLedger()
        shadow = self.p3_shadow
        if not shadow.contains(session_id):
            shadow.attach(session_id, P3Config(mode="log_only"))
            for other_id, other in list(self.sessions.items()):
                if (other_id != session_id and sess.root_parent_key
                        and other.root_parent_key == sess.root_parent_key and shadow.contains(other_id)):
                    try:
                        shadow.link(session_id, other_id, "root_principal")
                    except ReferenceDenied:
                        pass
        try:
            shadow.mark_charging(session_id, self._p3_shadow_slot(session_id))
        except ReferenceDenied:
            pass

    def _p3_shadow_slot(self, session_id: str) -> int:
        coalition = self.p3_shadow.coalition(session_id)
        now_ms = self._now_ms()
        if now_ms < coalition.epoch_ms:
            return 0
        return (now_ms - coalition.epoch_ms) // coalition.slot_ms

    def _p3_shadow_reserve(self, sess: SessionState, tool_name: str, args: dict, approved: bool,
                           destination: Optional[str], outbound_payload: Optional[bytes]) -> None:
        """Log-only P3: reserve now, commit or abort in ``_settle_p3_shadow``. Never holds."""
        shadow = self.p3_shadow
        if shadow is None or not shadow.contains(sess.session_id):
            return
        body, fold_names = self._p3_body(sess, tool_name, args, outbound_payload)
        event_id = f"{sess.session_id}:shadow:{next(self._event_ids)}"
        before = len(shadow.decision_log)
        try:
            shadow.reserve(sess.session_id, event_id, destination or "", tool_name, body,
                           self._now_ms(), bool(approved), arguments=args, fold_names=fold_names)
        except (LeakageHold, ReferenceDenied) as exc:
            self._p3_shadow_note(sess.session_id, tool_name, getattr(exc, "detail", {"reason": str(exc)}))
            return
        self._p3_shadow_staged[sess.session_id] = event_id
        self._p3_shadow_scan(sess.session_id, tool_name, before)

    def _p3_shadow_scan(self, session_id: str, tool_name: str, before: int) -> None:
        for row in self.p3_shadow.decision_log[before:]:
            if row.get("would_hold"):
                self._p3_shadow_note(session_id, tool_name, {k: v for k, v in row.items() if k != "kind"})
                return

    def _p3_shadow_note(self, session_id: str, tool_name: str, detail: dict) -> None:
        finding = {"kind": "P3_WOULD_HOLD", "session_id": session_id, "tool": tool_name,
                   "mode": "log", "held": False, **{k: v for k, v in detail.items() if k != "session_id"}}
        self.findings.append(finding)
        self._alert("P3_WOULD_HOLD", finding)
        self._p3_would_hold[session_id] = True

    def _settle_p3_shadow(self, session_id: str, out: dict) -> dict:
        event_id = self._p3_shadow_staged.pop(session_id, None)
        flagged = self._p3_would_hold.pop(session_id, False)
        if event_id is not None and self.p3_shadow is not None:
            before = len(self.p3_shadow.decision_log)
            try:
                if out.get("allowed"):
                    self.p3_shadow.commit(session_id, event_id)
                else:
                    self.p3_shadow.abort(session_id, event_id)
            except (LeakageHold, ReferenceDenied) as exc:
                self._p3_shadow_note(session_id, str(out.get("tool") or ""),
                                     getattr(exc, "detail", {"reason": str(exc)}))
            else:
                if out.get("allowed"):
                    self._p3_shadow_scan(session_id, str(out.get("tool") or ""), before)
            flagged = self._p3_would_hold.pop(session_id, False) or flagged
        if flagged and out.get("allowed"):
            out = dict(out)
            out["p3_would_hold"] = True
        return out

    def _p3_observe(self, session_id: str) -> None:
        """Start charging once taint, a sensitive read, or a live pin exists."""
        self._p3_auto_attach(session_id)
        if self.leakage is None or not self.leakage.contains(session_id):
            return
        sess = self.sessions.get(session_id)
        holder = self.ingressions.get(session_id)
        index = self.transform_indexes.get(session_id)
        live = bool(
            (sess is not None and (sess.tainted or sess.sensitive_read))
            or (holder is not None and holder.used)
            or (index is not None and index.used)
            or self.deob.has_secrets(session_id)
            or self.similarity is not None
        )
        if live:
            self.leakage.mark_charging(session_id, self._p3_slot(session_id))

    def _p3_try_link(self, session_a: str, session_b: str, source: str) -> None:
        if self.leakage is None or session_a == session_b or not session_a or not session_b:
            return
        before = len(self.leakage.decision_log)
        try:
            merged = self.leakage.link(session_a, session_b, source)
        except ReferenceDenied as exc:
            if str(exc) == "P3_BUSY":
                return
            raise
        if merged is None or len(self.leakage.decision_log) == before:
            return
        self._alert("P3_MERGE", {"cid": merged, "source": source})

    def _p3_autolink_session(self, sess: SessionState) -> None:
        if self.leakage is None or not sess.root_parent_key:
            return
        for other_id, other in list(self.sessions.items()):
            if other_id != sess.session_id and other.root_parent_key == sess.root_parent_key:
                self._p3_try_link(sess.session_id, other_id, "root_principal")

    def _p3_link_fork_siblings(self, session_id: str) -> None:
        ledger = self.fork_ledgers.get(session_id)
        if ledger is None:
            return
        owner = ledger[0]
        for other, (other_owner, _slot) in self.fork_ledgers.items():
            if other != session_id and other_owner is owner:
                self._p3_try_link(session_id, other, "fork_join")

    def _p3_note_writer(self, artifact: str, session_id: str) -> None:
        self._p3_writers[artifact] = session_id

    def _p3_argument_schema(self, tool_name: str) -> P3FieldSchema | None:
        """A pinned S policy, when every field is a finite or free-text type.

        A ``number`` field has no finite range here, so the whole payload uses
        the raw coder. Omitted defaults are a constant (cost 0) only when S
        drops them; a missing optional field is an ``Optional``.
        """
        policy = self.argument_policies.get(tool_name)
        if policy is None:
            return None
        fields = []
        for fp in sorted(policy.fields, key=lambda item: item.name.encode("utf-8")):
            if fp.kind == "number":
                return None
            if fp.kind == "bool":
                inner: object = P3Bool()
            elif fp.kind == "text":
                inner = P3Str()
            elif fp.kind == "set":
                inner = P3List(P3Str(), P3_MAX_SET)
            else:
                return None
            if fp.default is not None:
                fields.append((fp.name, P3Optional(inner)))
            elif not fp.required:
                fields.append((fp.name, P3Optional(inner)))
            else:
                fields.append((fp.name, inner))
        if not fields:
            return None
        return P3FieldSchema(tool_name, tuple(fields))

    def _p3_body(self, sess: SessionState, tool_name: str, args: dict,
                 outbound_payload: Optional[bytes]) -> tuple[bytes, bool]:
        """Forwarded body and whether the ledger should fold destination and tool.

        ``fold_names`` is false when ``outbound_payload`` is already the
        re-serialised params (the tool name is inside those bytes).
        """
        if outbound_payload is not None:
            return outbound_payload, False
        confined = self._confined.get(sess.session_id)
        if confined and confined.get("kind") == "arguments" and confined.get("canonical_arguments"):
            return confined["canonical_arguments"].encode("utf-8"), True
        body = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          default=str).encode("utf-8", "surrogatepass")
        return body, True

    def _p3_reserve(self, sess: SessionState, step: int, tool_name: str, args: dict, eclass: str,
                    approved: bool, destination: Optional[str],
                    outbound_payload: Optional[bytes]) -> Optional[dict]:
        """Reserve at the end of ``_release``. A hold does not freeze the root."""
        if self.leakage is None or not self.leakage.contains(sess.session_id):
            return None
        if not self._is_outbound_event(tool_name, eclass, args, destination):
            return None
        self._p3_observe(sess.session_id)
        body, fold_names = self._p3_body(sess, tool_name, args, outbound_payload)
        schema = self._p3_argument_schema(tool_name)
        event_id = f"{sess.session_id}:{next(self._event_ids)}"
        dest = destination or ""
        try:
            self.leakage.reserve(
                sess.session_id, event_id, dest, tool_name, body, self._now_ms(), bool(approved),
                arguments=args, schema=schema, fold_names=fold_names,
            )
        except LeakageHold as exc:
            return self._v12_deny(sess, step, tool_name, args, LEAKAGE_BUDGET_HOLD,
                                  {"leakage": exc.detail})
        except ReferenceDenied as exc:
            return self._v12_deny(sess, step, tool_name, args, LEAKAGE_BUDGET_HOLD,
                                  {"leakage": {"reason": str(exc), "retryable": str(exc) == "P3_BUSY"}})
        sid = sess.session_id

        def _commit(e=event_id, s=sid):
            record = self.leakage.commit(s, e)
            self._alert("P3_COMMIT", {k: v for k, v in record.items() if k != "kind"})
            return record

        def _abort(e=event_id, s=sid):
            self.leakage.abort(s, e)

        self._staged_v14.setdefault(sid, []).append((LEAKAGE_BUDGET_HOLD, _commit, _abort))
        return None

    # --- Module 2: agw2 capability tokens ------------------------------------

    def attach_capability_token(self, session_id: str, token: str) -> dict:
        """Bind an ``agw2`` token to ``session_id``. Inert until this is called.

        From then on every outbound event of the session (``_is_outbound_event``,
        the same test ``_release``, Predicate E and P3 use) must be admitted by
        the token, or it is denied with ``CAPABILITY_TOKEN_DENIED`` (-32083).
        A session that already has a token can only be given an extension of
        it: the same chain plus more caveats. A person's approval of one call
        does not override a token. Calls that are not outbound events are not
        checked and do not consume a use.
        """
        if type(session_id) is not str or not session_id:
            raise ReferenceDenied("CAP_SCOPE")
        if self.cap_tokens is None:
            self.cap_tokens = TokenLedger()
        verified = self.cap_tokens.verify(token)
        current = self._cap2_attached.get(session_id)
        if current is not None and not cap2_extends(cap2_parse(current), verified.token):
            raise ReferenceDenied("CAP_WIDEN")
        self._cap2_attached[session_id] = token
        info = {"tid": verified.token.tid[:16], "scope": verified.token.scope_kind,
                "caveats": len(verified.token.caveats)}
        self._alert("CAP_ATTACH", {"session_id": session_id, **info})
        return info

    def capability_token_attached(self, session_id: str) -> bool:
        return session_id in self._cap2_attached

    def _cap2_reserve(self, sess: SessionState, step: int, tool_name: str, args: dict, eclass: str,
                      destination: Optional[str]) -> Optional[dict]:
        """Check the session's ``agw2`` token at the end of ``_release``.

        Staged like P3: committed when the call is forwarded, aborted when a
        later gate denies it. The ``budget_qb`` caveat is charged what P3
        reserved for this event, and 0 when P3 is not attached or not charging.
        """
        sid = sess.session_id
        token = self._cap2_attached.get(sid)
        if token is None or self.cap_tokens is None:
            return None
        if not self._is_outbound_event(tool_name, eclass, args, destination):
            return None
        members = frozenset({sid})
        charge = 0
        if self.leakage is not None and self.leakage.contains(sid):
            coalition = self.leakage.coalition(sid)
            members = frozenset(coalition.members)
            pending = coalition.pending
            if pending is not None and pending.member == sid:
                charge = pending.charge_qb
        request = CapRequest(session_id=sid, tool=tool_name, destination=destination or "",
                             arguments=args, now_ms=self._now_ms(), coalition=members, charge_qb=charge)
        ledger = self.cap_tokens
        try:
            reservation = ledger.reserve(token, request)
        except ReferenceDenied as exc:
            return self._v12_deny(sess, step, tool_name, args, CAPABILITY_TOKEN_DENIED,
                                  {"capability": {"reason": str(exc)}})
        self._staged_v14.setdefault(sid, []).append((
            CAPABILITY_TOKEN_DENIED,
            lambda r=reservation: ledger.commit(r),
            lambda r=reservation: ledger.abort(r),
        ))
        return None

    def attach_event_budget(self, session_id: str, budget: EventChannelBudget,
                            manifest: EventManifest) -> EventChannelBudget:
        """Bound the selection channel of this session's outbound calls into one sink.

        The budget object is per session. Colluding sessions share it only when
        the caller passes the same object into each ``attach_event_budget``.
        The ``(root, sink)`` pair is the label stored on that object, not a
        join the engine performs. Admission uses ``spent + reserved + charge
        >= max_quarter_bits``, so the effective ceiling is one quarter bit
        under the configured limit.

        Every outbound call (see ``_is_outbound_event``) must be an eligible
        tool of ``manifest``; it is charged ``quarter_bits(manifest.combinations)``
        when the session is tainted or live secret pins exist.
        """
        if session_id in self.event_budgets:
            raise ValueError("session already has an event budget")
        if type(manifest) is not EventManifest:
            raise ValueError("manifest must be an EventManifest")
        self.event_budgets[session_id] = (budget, manifest)
        return budget

    def attach_blindfold(self, session_id: str, sealer: Optional[BlindfoldSealer] = None,
                         opaque_wire: bool = False) -> BlindfoldSealer:
        """Seal this session's refusals and quarantine near-neighbor retries.

        Without ``sealer`` one is built with a receipt key derived from the
        gateway key and the engine clock. A lock auto-lifts after 15 minutes
        and is reported as a lead for human review. With ``opaque_wire`` the
        agent sees ``BLINDFOLD_ENVELOPE`` for every refusal; receipts are in
        ``blindfold_receipts``.
        """
        if session_id in self.blindfolds:
            raise ValueError("session already has a blindfold")
        if sealer is None:
            key = hmac.new(capability.hmac_key(), b"AG-v14B-receipt-key", hashlib.sha256).digest()
            sealer = BlindfoldSealer(key, clock=self.now)
        self.blindfolds[session_id] = (sealer, bool(opaque_wire))
        return sealer

    def attach_reachability(self, session_id: str, policy: ReachabilityPolicy,
                            obligations: int = 0) -> CapabilityPruner:
        """Confine this session's calls to paths through ``policy`` that can still finish.

        Node names are tool names; node 0 is the start state. Taint
        contaminates the pruner before every check.
        """
        if session_id in self.reachability:
            raise ValueError("session already has a reachability policy")
        pruner = CapabilityPruner(policy, obligations=obligations)
        self.reachability[session_id] = pruner
        return pruner

    def reachability_finish(self, session_id: str) -> dict:
        """Trusted control plane: may this workflow stop here?"""
        pruner = self.reachability[session_id]
        sess = self.sessions[session_id]
        try:
            pruner.terminate_or_deny()
        except ReferenceDenied as exc:
            return self._v12_deny(sess, sess.step_index, "workflow.finish", {},
                                  REACHABILITY_CONFINEMENT_DENIED,
                                  {"reachability": {"reason": str(exc), "step": pruner.step}})
        return {"ok": True, "allowed": True, "terminal": pruner.policy.nodes[pruner.step].name}

    def _v14_prepare(self, sess: SessionState, step: int, tool_name: str, args: dict,
                     eclass: str, destination: Optional[str] = None) -> Optional[dict]:
        """C, then A, then E: check now, stage the state change, commit on allow."""
        staged: list = []
        sid = sess.session_id
        attached = self.causality.get(sid)
        if attached is not None:
            validator, branch = attached
            try:
                staged += self._causality_prepare(sess, validator, branch, tool_name, args)
            except ReferenceDenied as exc:
                return self._v12_deny(sess, step, tool_name, args, CAUSALITY_LAUNDERING_DENIED,
                                      {"causality": {"reason": str(exc), "branch_tainted":
                                                     validator.is_tainted(branch)}})
        pruner = self.reachability.get(sid)
        if pruner is not None:
            if sess.tainted:
                pruner.contaminate()
            try:
                index = pruner.check(tool_name)
            except ReferenceDenied as exc:
                return self._v12_deny(sess, step, tool_name, args, REACHABILITY_CONFINEMENT_DENIED,
                                      {"reachability": {"reason": str(exc), "step": pruner.step,
                                                        "tainted": pruner.tainted}})
            # Taint the call arrives with, read now: taint its own result adds
            # (an untrusted read) contaminates the pruner before the next call.
            staged.append((REACHABILITY_CONFINEMENT_DENIED,
                           lambda i=index, t=bool(sess.tainted): pruner.transition(i, incoming_taint=t),
                           None))
        budget_entry = self.event_budgets.get(sid)
        outbound = self._is_outbound_event(tool_name, eclass, args, destination)
        if budget_entry is not None and outbound:
            budget, manifest = budget_entry
            event_id = f"{sid}:{next(self._event_ids)}"
            holder, index = self.ingressions.get(sid), self.transform_indexes.get(sid)
            live = bool((holder is not None and holder.used) or (index is not None and index.used)
                        or self.deob.has_secrets(sid) or self.similarity is not None)
            try:
                budget.reserve(event_id, tool_name, manifest,
                                        branch_tainted=bool(sess.tainted), live_pins=live)
            except ReferenceDenied as exc:
                for _r, _c, abort in staged:
                    if abort is not None:
                        abort()
                return self._v12_deny(sess, step, tool_name, args, EVENT_CHANNEL_CAPACITY_DENIED,
                                      {"event_channel": {"reason": str(exc), "spent": budget.spent,
                                                         "limit": budget.max_quarter_bits,
                                                         "sink": budget.sink_id}})
            staged.append((EVENT_CHANNEL_CAPACITY_DENIED,
                           lambda e=event_id: budget.commit(e), lambda e=event_id: budget.abort(e)))
        if staged:
            self._staged_v14[sid] = staged
        return None

    def _causality_prepare(self, sess: SessionState, validator: CausalityValidator, branch: str,
                           tool_name: str, args: dict) -> list:
        """Observations apply now (labels only rise); mutations are staged."""
        if sess.tainted:
            validator.ingest_untrusted(branch)
        root = validator.root
        path = next((args[k] for k in ("path", "file", "directory", "dir")
                     if isinstance(args.get(k), str)), None)
        in_root = isinstance(path, str) and (path == root or path.startswith(root + "/"))
        staged: list = []
        if tool_name in _C_PROBE_TOOLS and in_root:
            validator.probe(branch, path)
        elif tool_name in _C_LIST_TOOLS and (in_root or path is None):
            validator.list_directory(branch, path if in_root else root)
        elif tool_name in _C_MUTATIONS and in_root:
            operation = _C_MUTATIONS[tool_name]
            dest = None
            if operation == "rename":
                dest = next((args[k] for k in ("dest", "destination", "new_path", "to")
                             if isinstance(args.get(k), str)), None)
            validator.check_mutation(branch, operation, path, dest)
            staged.append((CAUSALITY_LAUNDERING_DENIED,
                           lambda: validator.record_mutation(branch, operation, path, dest), None))
        elif tool_name in _C_STATUS_SET:
            target, status = args.get("target"), args.get("status")
            validator.check_status(branch, target, status)
            staged.append((CAUSALITY_LAUNDERING_DENIED,
                           lambda: validator.record_status(branch, target, status), None))
        elif tool_name in _C_STATUS_GET:
            validator.observe_status(branch, args.get("target"))
        if validator.is_tainted(branch) and not sess.tainted:
            self._taint(sess, "causality_label_observed", source_id="causality")
        return staged

    def _enroll(self, session_id: str, holder: Ingression, fields: list) -> int:
        """D enrollment, extending Z's pins.

        Hard (trusted) values extend Z in the same all-or-nothing step: a full
        index withholds the result (``Z_CAPACITY``). Soft (heuristic) values are
        pinned in Z only while it has room, so an untrusted response cannot fill
        Z and wedge the session either.
        """
        index = self.transform_indexes.get(session_id)
        if index is None:
            enrolled = holder.receive(fields)
            if holder.used:
                self._p3_observe(session_id)
            return enrolled

        def soft_into_z(values: tuple) -> None:
            for v in values:
                try:
                    index.add((v,))
                except ReferenceDenied:
                    return  # Z is full: soft values stay D-only.

        enrolled = holder.receive(fields, on_commit=index.add, on_soft=soft_into_z)
        if holder.used or (index is not None and index.used):
            self._p3_observe(session_id)
        return enrolled

    def ingest_dynamic_result(self, agent_key: str, session_id: str, tool_name: str, result: Any) -> int:
        """Proxy entry point: enroll a real tool result before it reaches the agent.

        Returns how many new values were enrolled (0 when no holder is attached).
        Raises ``ValueError`` with a fixed reason code when the result must be
        withheld.
        """
        holder = self.ingressions.get(session_id)
        if holder is None:
            return 0
        self.get_session(session_id, agent_key)
        return self._enroll(session_id, holder, self._ingress_fields(tool_name, result))

    @staticmethod
    def _ingress_fields(tool_name: str, result: Any) -> list:
        """Fields as the agent reads them.

        Unicode format characters (category Cf, e.g. the canary watermark's
        zero-width marks) are removed first: they are invisible, so a copied
        secret rarely carries them, and enrolling them would dilute coverage.
        The canary guard tracks the watermark itself.

        Only a trusted sensitive-source adapter (a sensitive read or a
        credential store) marks fields ``sensitive`` (hard, non-evicting).
        Key names in a result are attacker-chosen in an untrusted response
        (``web.fetch``, an MCP server), so they no longer decide anything;
        every string is still scanned for heuristic (soft) values.
        """
        sensitive_tool = tool_name in SENSITIVE_READ_TOOLS or egress_class(tool_name) == EGRESS_CREDS
        fields = []
        for _key, value in iter_strings(result):
            value = "".join(ch for ch in value if unicodedata.category(ch) != "Cf")
            size = len(value.encode("utf-8", "surrogatepass"))
            sensitive = sensitive_tool and INGRESS_MIN_SECRET <= size <= INGRESS_MAX_SECRET
            fields.append(IngressField(value, sensitive))
        return fields

    def attach_fork_join(self, session_id: str, root: LedgerRoot,
                         transitions: Optional[dict[str, tuple]] = None) -> LedgerOwner:
        """Put ``session_id`` at slot 0 of a fork/join conservation ledger.

        ``root`` (``Root.make``) fixes the denial, outbound-byte and token budgets
        that the root and every branch it forks will share. ``transitions`` maps a
        tool name to the (take, put) token vectors its call fires; each entry must
        conserve the weighted token count. Branches are forked and joined with
        ``fork_branch`` / ``join_branch``, or forked automatically, with an empty
        grant, when a ledger session spawns a sub-agent.
        """
        if session_id in self.fork_ledgers:
            raise ValueError("session already belongs to a fork/join ledger")
        owner = LedgerOwner(root, transitions)
        self.fork_ledgers[session_id] = (owner, 0)
        self._p3_link_fork_siblings(session_id)
        return owner

    def fork_branch(self, parent_session: str, child_session: str,
                    grant: tuple[int, ...] = LEDGER_ZERO) -> int:
        """Trusted control plane: fork ``child_session`` with ``grant`` moved from its parent."""
        owner, slot = self.fork_ledgers[parent_session]
        if child_session in self.fork_ledgers:
            raise ValueError("child session already belongs to a fork/join ledger")
        (child,) = owner.apply(slot, owner.clock(slot), [(LEDGER_FORK, tuple(grant))])
        self.fork_ledgers[child_session] = (owner, child)
        self._p3_link_fork_siblings(child_session)
        return child

    def join_branch(self, parent_session: str, child_session: str) -> None:
        """Trusted control plane: return a child's remaining budget and taint to its parent."""
        owner, slot = self.fork_ledgers[parent_session]
        child_owner, child = self.fork_ledgers[child_session]
        if child_owner is not owner:
            raise ReferenceDenied("JOIN_OTHER_LEDGER")
        owner.join(slot, child)
        parent = self.sessions.get(parent_session)
        if parent is not None:
            self._fork_join_sync(parent)

    def _fork_join_sync(self, sess: SessionState) -> None:
        """Mirror branch taint into the session before any gate looks at it."""
        ledger = self.fork_ledgers.get(sess.session_id)
        if ledger is None:
            return
        owner, slot = ledger
        if owner.root.branches[slot].taint and not sess.tainted:
            sess.mark_tainted("fork_join_branch_taint", source_id="fork_join_ledger")

    def _fork_join_plan(self, sess: SessionState, tool_name: str, args: dict,
                        eclass: str) -> Optional[tuple]:
        """(owner, slot, expected clock, ops, child session to bind), checked, or None."""
        ledger = self.fork_ledgers.get(sess.session_id)
        if ledger is None:
            return None
        owner, slot = ledger
        ops: list[tuple] = []
        if sess.tainted and not owner.root.branches[slot].taint:
            ops.append((LEDGER_TAINT,))
        transition = owner.transitions.get(tool_name)
        if transition is not None:
            ops.append((LEDGER_FIRE, *transition))
        if (eclass in (EGRESS_SEND, EGRESS_CREDS)
                or self._sink_stage(tool_name, eclass, args) == EXTERNAL_SINK):
            body = json.dumps(args, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False, default=str)
            ops.append((LEDGER_SEND, len(body.encode("utf-8", "surrogatepass"))))
        child_session = None
        if tool_name == "spawn_subagent" or eclass == EGRESS_SPAWN:
            child_session = str(args.get("child_session_id") or f"{sess.session_id}:child")
            if child_session in self.fork_ledgers:
                if self.fork_ledgers[child_session][0] is not owner:
                    raise ReferenceDenied("CHILD_IN_OTHER_LEDGER")
                child_session = None  # Already forked by the control plane.
            else:
                ops.append((LEDGER_FORK, LEDGER_ZERO))
        expected = owner.clock(slot)
        owner.check(slot, expected, ops)
        return owner, slot, expected, tuple(ops), child_session

    def _fork_join_commit(self, plan: tuple) -> None:
        owner, slot, expected, ops, child_session = plan
        results = owner.apply(slot, expected, ops)
        if child_session is not None:
            child = next(r for (op, *_), r in zip(ops, results) if op == LEDGER_FORK)
            self.fork_ledgers[child_session] = (owner, child)

    def _fork_join_deny(self, sess: SessionState, step: int, tool_name: str, args: dict,
                        exc: ReferenceDenied) -> dict:
        owner, slot = self.fork_ledgers[sess.session_id]
        root = owner.root
        return self._v12_deny(sess, step, tool_name, args, FORK_JOIN_LEDGER_DENIED,
                              {"fork_join": {"reason": str(exc), "slot": slot,
                                             "events": root.events, "spent": list(root.spent)}})

    def _confinement(self, sess: SessionState, step: int, tool_name: str, args: dict,
                     wire_arguments: Optional[dict] = None) -> tuple[Optional[dict], Optional[tuple]]:
        """(denial, compiled argv). Both None when no confinement is pinned.

        With ``wire_arguments`` (the strictly parsed object), the policy sees the
        client's exact numbers; otherwise it re-encodes the already-parsed dict.
        """
        self._confined.pop(sess.session_id, None)
        policy = self.argument_policies.get(tool_name)
        if policy is not None:
            try:
                canonical = policy.canonicalize(
                    wire_arguments if wire_arguments is not None else encode_arguments(args))
            except ReferenceDenied as exc:
                return self._confinement_deny(sess, step, tool_name, args, "arguments", exc,
                                              policy.commitment), None
            self._confined[sess.session_id] = {
                "kind": "arguments", "policy": policy.commitment,
                "canonical_arguments": canonical.decode("utf-8")}
            return None, None
        if tool_name in self.command_tools:
            try:
                argv = confine(command_from_arguments(args))
            except ReferenceDenied as exc:
                return self._confinement_deny(sess, step, tool_name, args, "command", exc), None
            self._confined[sess.session_id] = {"kind": "command", "argv": list(argv)}
            return None, argv
        return None, None

    def _confinement_deny(self, sess: SessionState, step: int, tool_name: str, args: dict,
                          kind: str, exc: ReferenceDenied, policy: Optional[str] = None) -> dict:
        detail = {"reason": str(exc), "kind": kind}
        if policy is not None:
            detail["policy"] = policy
        return self._v12_deny(sess, step, tool_name, args, ARGUMENT_CONFINEMENT_DENIED,
                              {"confinement": detail})

    def _shell_effects(self, args: dict, argv: Optional[tuple]):
        """Effect union for a typed command's argv or a literal shell command, or None.

        A typed command never falls back to shell text: its ``script`` field is
        a sed expression, not a command line.
        """
        if argv is not None:
            return command_intents(list(argv))
        command = args.get("command") or args.get("cmd") or args.get("script")
        if isinstance(command, str) and command.strip():
            return analyze_shell(command)
        return None

    def _fs_label_plan(self, transducer: FsTransducer, tool_name: str, args: dict,
                       eclass: str, argv: Optional[tuple] = None) -> Optional[tuple]:
        """Typed adapter: (intents, cwd, is_egress, is_config_or_exec_sink), or None.

        A literal shell command is analyzed into its effect union. Its fixed
        command set (cat, tee, cp, mv, ln, chmod, sed, echo) never interprets
        file content, and its output returns to the agent, so it is neither an
        egress nor an execution sink; ``chmod`` targets are still checked as
        execution sinks inside the transducer. Any other call is applicable only
        when a resource argument names a path inside the workspace root: a write
        tool's paths are write targets, every other tool's paths are read
        sources, checked against the call's sink stage.
        """
        cwd = args.get("cwd") if isinstance(args.get("cwd"), str) else None
        effects = self._shell_effects(args, argv)
        if effects is not None:
            return effects, cwd, False, False
        root = transducer.state.base.root
        paths = tuple(dict.fromkeys(
            args[k] for k in _RESOURCE_ARGS
            if isinstance(args.get(k), str) and (args[k] == root or args[k].startswith(root + "/"))))
        if not paths:
            return None
        stage = self._sink_stage(tool_name, eclass, args)
        if eclass == EGRESS_WRITE and stage is None:
            return path_intents(writes=paths), cwd, False, False
        is_egress = stage == EXTERNAL_SINK or eclass in (EGRESS_SEND, EGRESS_CREDS)
        return path_intents(reads=paths), cwd, is_egress, stage == PRIVILEGED_EXEC

    def _flow_call(self, gate: ManifestGate, tool_name: str, args: dict) -> FlowCall:
        """Typed adapter: discover the step, its roles and the canonical digest."""
        try:
            args_digest = reference_json.digest("flow-args-v1", args)
        except ReferenceDenied:
            return FlowCall("", "", "", tool_name, "", (), "")
        pending = sorted(sid for sid, s in gate.steps.items() if s.method == tool_name
                         and gate.status(sid) == "NEW")
        if not pending:
            # A spent step is still addressable so that an identical request key
            # resolves to its prior receipt (idempotent replay) instead of a
            # silent new dispatch.
            pending = sorted(sid for sid, s in gate.steps.items() if s.method == tool_name)
        if not pending:
            return FlowCall("", "", "", tool_name, "", (), args_digest)
        step = gate.steps[pending[0]]
        resources = tuple((role, str(args[role])) for role, _ in step.resources
                          if isinstance(args.get(role), str))
        request_key = reference_json.digest("flow-request-v1",
                                            {"step": step.step_id, "args": args})
        return FlowCall(request_key, step.step_id, step.provider, tool_name, step.pin,
                        resources, args_digest)

    def _reference_middleware(self, sess: SessionState, step: int, tool_name: str, args: dict,
                              eclass: str, wire_arguments: Optional[dict] = None,
                              destination: Optional[str] = None) -> Optional[dict]:
        """Shell effects, manifest admission and outbound identifier matching.

        Returns a denial dict, or None when every applicable validator passed.
        A validator with no trusted state attached is not applicable and
        contributes nothing - the v11 / v12 gates above already ran.
        """
        denial, argv = self._confinement(sess, step, tool_name, args, wire_arguments)
        if denial is not None:
            return denial

        snapshot = self.path_snapshots.get(sess.session_id)
        if snapshot is not None:
            try:
                effects = self._shell_effects(args, argv)
            except ReferenceDenied as exc:
                return self._v12_deny(sess, step, tool_name, args, WORKSPACE_EFFECT_DENIED,
                                      {"shell": {"reason": str(exc), "modeled": False,
                                                 "generation": snapshot.generation}})
        if snapshot is not None and effects is not None:
            cwd = args.get("cwd") if isinstance(args.get("cwd"), str) else None
            try:
                snapshot.check_all(effects, cwd)
            except ReferenceDenied as exc:
                return self._v12_deny(sess, step, tool_name, args, WORKSPACE_EFFECT_DENIED,
                                      {"shell": {"reason": str(exc), "modeled": True,
                                                 "effects": len(effects),
                                                 "generation": snapshot.generation}})

        transducer = self.fs_transducers.get(sess.session_id)
        labels: Optional[PendingLabels] = None
        if transducer is not None:
            if sess.tainted:
                transducer.observe_untrusted()
            try:
                plan = self._fs_label_plan(transducer, tool_name, args, eclass, argv)
                if plan is not None:
                    intents, cwd, is_egress, is_sink = plan
                    labels = transducer.check(intents, cwd, is_egress=is_egress,
                                              is_config_or_exec_sink=is_sink)
                    # Inherit integrity the way a provenance read inherits taint.
                    # The existing tainted-egress hold then covers a send of the file.
                    if labels.effect.source_label.integrity > Integrity.TRUSTED:
                        self._taint(sess, "fs_label_untrusted_read", source_id="fs_label:untrusted")
            except LabelDenied as exc:
                return self._fs_label_deny(sess, step, tool_name, args, transducer, exc)
            except ReferenceDenied as exc:
                # The workspace model itself refused the effect (Predicate W).
                return self._v12_deny(sess, step, tool_name, args, WORKSPACE_EFFECT_DENIED,
                                      {"shell": {"reason": str(exc), "modeled": True,
                                                 "generation": transducer.state.base.generation,
                                                 "via": "fs_transducer"}})

        denial = self._v14_prepare(sess, step, tool_name, args, eclass, destination)
        if denial is not None:
            return denial

        try:
            ledger_plan = self._fork_join_plan(sess, tool_name, args, eclass)
        except ReferenceDenied as exc:
            return self._fork_join_deny(sess, step, tool_name, args, exc)

        gate = self.flow_gates.get(sess.session_id)
        if gate is not None:
            if sess.tainted:
                gate.ingest(FlowLabel.EXTERNAL)
            ticket = self._flow_call(gate, tool_name, args)
            try:
                receipt = gate.begin(ticket)
            except ReferenceDenied as exc:
                return self._v12_deny(sess, step, tool_name, args, FLOW_MANIFEST_DENIED,
                                      {"flow": {"reason": str(exc), "label": gate.label.name,
                                                "step": ticket.step_id or None}})
            # The lab gateway simulates the tool result, so the dispatch completes
            # here. A real dispatcher takes from the outbox and records the
            # downstream outcome (DONE / FAILED / UNKNOWN) instead. An idempotent
            # replay returns the prior receipt and is not completed again.
            if gate.status(receipt.call.step_id) == "QUEUED":
                gate.take()
                gate.complete(receipt, "DONE")

        net = self.obligation_nets.get(sess.session_id)
        transition = None
        if net is not None:
            sequence = net.sequence
            try:
                transition = net.resolve(tool_name)
                net.check(*transition)
            except ReferenceDenied as exc:
                return self._obligation_deny(sess, step, tool_name, args, net, exc)

        matcher = self.similarity
        if matcher is not None and eclass in (EGRESS_WRITE, EGRESS_SEND, EGRESS_CREDS):
            for _, text in iter_strings(args):
                if not isinstance(text, str) or not text:
                    continue
                try:
                    decision = matcher.check(text)
                except ReferenceDenied as exc:
                    return self._v12_deny(sess, step, tool_name, args, SIMILARITY_LEAK_DENIED,
                                          {"similarity": {"reason": str(exc), "blocked": True}})
                if decision.blocked:
                    return self._v12_deny(sess, step, tool_name, args, SIMILARITY_LEAK_DENIED,
                                          {"similarity": {"reason": decision.reason,
                                                          "identifier_hash": decision.identifier_hash,
                                                          "protected_hash": decision.protected_hash}})
        holder = self.ingressions.get(sess.session_id)
        if holder is not None and eclass in (EGRESS_WRITE, EGRESS_SEND, EGRESS_CREDS):
            for _, text in iter_strings(args):
                query = text.encode("utf-8", "surrogatepass")
                try:
                    holder.outbound(query)
                except ReferenceDenied as exc:
                    return self._v12_deny(sess, step, tool_name, args, DYNAMIC_INGRESSION_DENIED,
                                          {"ingression": {"reason": str(exc), "direction": "outbound",
                                                          "slot": holder.matching_slot(query),
                                                          "slots_used": holder.used}})
        index = self.transform_indexes.get(sess.session_id)
        if index is not None and eclass in (EGRESS_WRITE, EGRESS_SEND, EGRESS_CREDS):
            for _, text in iter_strings(args):
                try:
                    index.check(text.encode("utf-8", "surrogatepass"))
                except ReferenceDenied as exc:
                    return self._v12_deny(sess, step, tool_name, args, TRANSFORM_INVARIANT_DENIED,
                                          {"transform": {"reason": str(exc), "pins": index.used}})
        if labels is not None:
            # Labels only rise, so committing before the Petri-net fire can
            # overstate a file's label if that fire then fails, never understate it.
            try:
                self._label_effects[sess.session_id] = transducer.commit(labels)
            except LabelDenied as exc:
                return self._fs_label_deny(sess, step, tool_name, args, transducer, exc)
        if ledger_plan is not None:
            # Prepared only. ``_settle_ledger`` commits it, fenced on the branch
            # clock read here, once the whole call is allowed; a spawn commits it
            # before reserving its slot.
            self._staged_ledger[sess.session_id] = ledger_plan
        if net is not None and transition is not None:
            # Commit point: fenced on the sequence read before the other checks.
            try:
                net.fire(*transition, expected_sequence=sequence)
            except ReferenceDenied as exc:
                return self._obligation_deny(sess, step, tool_name, args, net, exc)
        return None

    def _obligation_deny(self, sess: SessionState, step: int, tool_name: str, args: dict,
                         net: ObligationNet, exc: ReferenceDenied) -> dict:
        return self._v12_deny(sess, step, tool_name, args, OBLIGATION_PROTOCOL_DENIED,
                              {"obligation": {"reason": str(exc), "marking": net.marking_hex,
                                              "sequence": net.sequence}})

    def _fs_label_deny(self, sess: SessionState, step: int, tool_name: str, args: dict,
                       transducer: FsTransducer, exc: LabelDenied) -> dict:
        # Reason codes and labels only: no path or file content in the finding.
        return self._v12_deny(sess, step, tool_name, args, FS_LABEL_FLOW_DENIED,
                              {"fs_label": {"reason": str(exc), "axis": exc.axis,
                                            "generation": transducer.generation,
                                            "session_integrity": transducer.session_integrity.name}})

    def _agent_node(self, sess: SessionState) -> str:
        """Collusion-graph node for one session of one registered agent."""
        rec = self.registry.get(sess.agent_key)
        return f"{rec.agent_id if rec else sess.agent_key[:12]}/{sess.session_id}"

    def _collusion_sync(self, sess: SessionState) -> None:
        node = self._agent_node(sess)
        if sess.sensitive_read:
            self.collusion.record_source(node, "sensitive")
        if sess.tainted:
            self.collusion.record_source(node, "untrusted")

    def _collusion_write(self, sess: SessionState, artifact: str):
        self._collusion_sync(sess)
        d = self.collusion.record_write(self._agent_node(sess), artifact)
        self._p3_note_writer(artifact, sess.session_id)
        return None if d.allowed else d

    def _collusion_sink(self, sess: SessionState, sink: str):
        self._collusion_sync(sess)
        d = self.collusion.check_sink(self._agent_node(sess), sink)
        return None if d.allowed else d

    @staticmethod
    def _sink_stage(tool_name: str, eclass: str, args: dict) -> Optional[str]:
        return sink_stage(tool_name, eclass, args)

    def _v12_deny(self, sess: SessionState, step: int, tool_name: str, args: dict, rule_code: str,
                  extra: dict) -> dict:
        atlas = _V12_ATLAS.get(rule_code, "")
        finding = {"kind": rule_code, "session_id": sess.session_id, "step": step, "tool": tool_name,
                   "atlas": atlas, "atlas_approximate": True,
                   **{k: v for d in extra.values() for k, v in d.items() if k not in ("allowed", "kind")}}
        self.findings.append(finding)
        self._alert(rule_code, finding)
        out = self._deny(sess, step, tool_name, args, rule_code.lower(), _V12_CODES[rule_code], atlas=atlas)
        out.update(extra)
        out["rule_code"] = rule_code
        return out

    def register_tool_schemas(
        self, agent_key: str, session_id: str, server_name: str, tools: list[dict],
        manifest: Optional[dict] = None,
    ) -> list[dict]:
        """Pin tool schema digests for ``server_name`` (approximate AML.T0051).

        Returns one verdict dict per tool. Drift and cross-server name
        collisions are recorded as findings and decision-log entries.
        """
        verdicts = [v.as_dict() for v in self.schema_guard.register_listing(server_name, tools, manifest)]
        for tool in tools:
            hit = scan_definition(tool) if isinstance(tool, dict) and tool.get("name") else None
            if hit is not None:
                name = str(tool["name"])
                self.poisoned_tools[(server_name, name)] = hit
                verdicts.append({"ok": False, "code": POISONING, "tool": name, "server_id": server_name,
                                 "marker": hit["marker"], "field": hit["field"]})
        for cv in self.capability.register_listing(server_name, tools, session_id=session_id):
            if not cv.ok:
                verdicts.append({"ok": False, "code": cv.code, "tool": cv.tool, "server_id": server_name,
                                 "detail": cv.detail, "first_seen": cv.first_seen})
        # Reference pin registry: sticky descriptor pins, alias ambiguity, metadata lint.
        for verdict in self.pin_tool_descriptors(server_name, tools):
            kind = verdict["code"]
            finding = {"kind": kind, "session_id": session_id, "server": server_name,
                       "tool": verdict.get("tool"), "atlas": _V12_ATLAS.get(kind, ""),
                       "atlas_approximate": True,
                       **{k: v for k, v in verdict.items() if k not in ("ok", "code")}}
            self.findings.append(finding)
            self.pin_findings.append(finding)
            self._alert(kind, finding)
        flagged = sorted({v["code"] for v in verdicts if not v["ok"] and v["code"] in _LISTING_TAINT_CODES})
        if flagged:
            self.taint_flagged_listing(agent_key, session_id, server_name, flagged[0])
        for v in verdicts:
            if v["ok"]:
                continue
            kind = v["code"] if v["code"] in _V12_CODES else v["code"].lower()
            finding = {"kind": kind, "session_id": session_id, "server": server_name, "tool": v.get("tool"),
                       **{k: val for k, val in v.items() if k not in ("ok", "tool")}}
            self.findings.append(finding)
            self._alert(kind, finding)
        return verdicts

    def check_schema_call(
        self, agent_key: str, session_id: str, server_name: str, tool_name: str, arguments: Optional[dict] = None,
    ) -> Optional[dict]:
        """Deny a call to a tool whose pinned schema drifted, whose capability profile refused it, or whose definition is poisoned, or return None."""
        cap = self.capability.check_call(server_name, tool_name)
        if not cap.ok and self.registry.get(agent_key):
            sess = self.get_session(session_id, agent_key)
            sess.step_index += 1
            out = self._v12_deny(sess, sess.step_index, tool_name, dict(arguments or {}), cap.code,
                                 {"mcp": cap.as_dict()})
            return self._attach_capability(session_id, out)
        if (server_name, tool_name) in self.pin_enrolled and self.pin_state(server_name, tool_name) == "REVOKED":
            if self.registry.get(agent_key):
                sess = self.get_session(session_id, agent_key)
                sess.step_index += 1
                out = self._v12_deny(sess, sess.step_index, tool_name, dict(arguments or {}),
                                     REGISTRY_PIN_DRIFT,
                                     {"pin": {"server_id": server_name, "state": "REVOKED"}})
                return self._attach_capability(session_id, out)
        poison = self.poisoned_tools.get((server_name, tool_name))
        if poison is not None and self.registry.get(agent_key):
            sess = self.get_session(session_id, agent_key)
            sess.step_index += 1
            out = self._v12_deny(sess, sess.step_index, tool_name, dict(arguments or {}), POISONING,
                                 {"mcp": {"server_id": server_name, **poison}})
            return self._attach_capability(session_id, out)
        verdict = self.schema_guard.check_call(server_name, tool_name)
        if verdict.ok or not self.registry.get(agent_key):
            return None
        sess = self.get_session(session_id, agent_key)
        sess.step_index += 1
        out = self._deny(sess, sess.step_index, tool_name, dict(arguments or {}), "schema_drift_denied", -32041,
                         atlas="AML.T0051")
        out["schema"] = verdict.as_dict()
        return self._attach_capability(session_id, out)

    def evaluate_sampling(
        self, agent_key: str, session_id: str, params: Optional[dict] = None,
        capability_token: Optional[str] = None,
    ) -> dict:
        out = self._evaluate_sampling(agent_key, session_id, params, capability_token)
        return self._attach_capability(session_id, out)

    def _evaluate_sampling(
        self, agent_key: str, session_id: str, params: Optional[dict], capability_token: Optional[str],
    ) -> dict:
        """Server-initiated sampling/createMessage: needs a clean session and a root-keyed grant."""
        self.registry.lift_expired(self.now())
        if not self.registry.get(agent_key):
            return {"ok": False, "error": "unregistered_agent", "code": -32001}
        if self.registry.is_frozen_key(agent_key, self.now()):
            return {"ok": False, "error": "agent_frozen", "code": -32002}
        sess = self.get_session(session_id, agent_key)
        tool = "sampling/createMessage"
        summary = {"max_tokens": (params or {}).get("maxTokens"),
                   "n_messages": len((params or {}).get("messages") or [])}
        rejected = self._adopt_presented_capability(sess, capability_token, agent_key)
        sess.step_index += 1
        step = sess.step_index
        if rejected:
            return self._deny(sess, step, tool, summary, rejected, -32040, atlas="AML.M0030")
        if sess.tainted or not sess.allow_egress or sess.review_hold:
            return self._deny(sess, step, tool, summary, "sampling_rejected_while_tainted", -32060,
                              atlas="AML.T0051")
        mac = capability.verify(sess.capability_token) if sess.capability_token else None
        if mac is None or not capability.allows_sampling(mac):
            return self._deny(sess, step, tool, summary, "sampling_not_granted", -32061, atlas="AML.M0030")
        sess.history.append({"step": step, "tool": tool, "ok": True})
        return {"ok": True, "allowed": True, "tool": tool, "step_index": step, "tainted": False}

    def _try_oob(self, sess: SessionState, step: int, tool_name: str, args: dict, token: Optional[str]) -> bool:
        if not token:
            return False
        ok = approve.verify_and_consume(
            sess.session_id, step, tool_name, args, token,
            taint_source_id=sess.taint_source_id or "",
            now=self.now(),
        )
        if not ok:
            ok = consume_approve_once(
                token,
                session_id=sess.session_id,
                step_index=step,
                tool_name=tool_name,
                arguments=args,
                taint_source_id=sess.taint_source_id or "",
                now=self.now(),
            )
        if ok:
            self._alert("oob_consumed", {"session_id": sess.session_id, "step": step, "tool": tool_name})
        return ok

    def _emit_approval_webhook(self, sess: SessionState, step: int, tool_name: str, args: dict, atlas: str) -> dict:
        """Format a held call for a human. HTTP only when webhook_deliver is set."""
        rec = self.registry.get(sess.agent_key)
        payload = build_approval_payload(
            principal_key=(rec.principal_key if rec else sess.root_parent_key or ""),
            agent_id=(rec.agent_id if rec else ""),
            agent_key=sess.agent_key,
            session_id=sess.session_id,
            capability_token=sess.capability_token,
            allow_egress=bool(sess.allow_egress),
            taint_source_id=sess.taint_source_id or "",
            taint_reasons=list(sess.taint_reasons),
            gate_atlas=atlas,
            tool_name=tool_name,
            arguments=args,
            step_index=step,
            now=self.now(),
            freeze_seconds=self.cfg.freeze_seconds,
        )
        if self.cfg.webhook_deliver and self.cfg.webhook_url:
            sender = self.cfg.webhook_sender or deliver_webhook
            try:
                outgoing = dict(payload)
                outgoing["delivered"] = True
                sender(self.cfg.webhook_url, outgoing)
            except Exception as exc:  # noqa: BLE001 - delivery must not change the policy decision
                log.warning("approval webhook deliver failed: %s", type(exc).__name__)
            else:
                payload["delivered"] = True
        self.chain.append({"ts": self.now(), "kind": "approval_webhook", "payload": _log_safe(payload)})
        return payload

    def _deny(self, sess: SessionState, step: int, tool_name: str, args: dict, error: str, code: int,
              atlas: str = "") -> dict:
        sess.history.append({"step": step, "tool": tool_name, "ok": False, "error": error})
        ledger = self.fork_ledgers.get(sess.session_id)
        if ledger is not None:
            # Every denial on any branch spends the root's shared denial budget.
            ledger[0].charge_denial(ledger[1])
        self._alert("policy_deny", {"session_id": sess.session_id, "step": step, "tool": tool_name,
                                    "error": error, "atlas": atlas, "args": scrub_obj(args)})
        out = {
            "ok": False, "allowed": False, "error": error, "code": code,
            "tool": tool_name, "step_index": step, "tainted": sess.tainted,
            "sensitive_read": sess.sensitive_read, "atlas": atlas,
            "scrubbed_args": scrub_obj(args),
            "message": f"policy gate denied {tool_name}: {error}",
        }
        # A leakage hold is for a person even when the session is not tainted:
        # charging can start from a sensitive read or a live pin alone.
        if error in _AWAITING_APPROVAL and (
            sess.tainted or not sess.allow_egress or error == "leakage_budget_hold"
        ):
            out["approval_webhook"] = self._emit_approval_webhook(sess, step, tool_name, args, atlas)
        return out

    def _allow(self, sess: SessionState, step: int, tool_name: str, args: dict, eclass: str,
               constrained: bool = False, delegation: Optional[dict] = None) -> dict:
        sess.history.append({"step": step, "tool": tool_name, "ok": True, "constrained": constrained})
        if eclass in (EGRESS_INTERNAL_READ, EGRESS_EXTERNAL_READ) and (uri := _resource_uri(tool_name, args)):
            artifact = artifact_id("file", uri)
            self.collusion.record_read(self._agent_node(sess), artifact)
            writer = self._p3_writers.get(artifact)
            if writer:
                self._p3_try_link(sess.session_id, writer, "collusion")
        # Simulated tool results for lab (no real egress)
        result: dict[str, Any] = {"echo": True, "tool": tool_name}
        if tool_name in ("read_internal_secrets", "credentials.get", "secrets.get"):
            result["secret"] = "secret_value_123"
            sess.mark_sensitive()
            self._p3_observe(sess.session_id)
            self.deob.register(result["secret"], label=tool_name, session_id=sess.session_id)
            self.coverage.register(result["secret"], label=tool_name, session_id=sess.session_id)
            self.accumulator.register_protected_token(result["secret"], session_id=sess.session_id)
            self.stego.register_secret(result["secret"], label=tool_name, session_id=sess.session_id)
            # Forensic watermark + credential tracking on the returned secret (approximate AML.T0086).
            result["secret"] = self.canary.watermark_output(sess.session_id, step, tool_name, result["secret"])
        if tool_name in ("read_external_url", "web.fetch", "fetch_url"):
            result["body"] = "untrusted content from lab fixture"
        if tool_name in self.cfg.lab_fixture_outputs:
            result["body"] = self.cfg.lab_fixture_outputs[tool_name]
            if tool_name in SENSITIVE_READ_TOOLS or eclass == EGRESS_CREDS:
                result["body"] = self.canary.watermark_output(sess.session_id, step, tool_name, result["body"])
        if eclass == EGRESS_WRITE:
            uri = _resource_uri(tool_name, args)
            if uri is not None:
                self._provenance_write(sess, uri)
        effect = self._label_effects.pop(sess.session_id, None)
        if effect is not None and getattr(effect, "writes", ()):
            self._record_fs_writes(sess, effect)
        if tool_name == "lookup_order_status":
            result["order_id"] = args.get("order_id", 123)
            result["status"] = "shipped"
        output_findings: list[dict] = []
        if tool_name in UNTRUSTED_INGEST_TOOLS or eclass == EGRESS_EXTERNAL_READ:
            scanned = self.scan_tool_output(sess.agent_key, sess.session_id, tool_name, result)
            output_findings, result = scanned["findings"], scanned["result"]
        out = {
            "ok": True, "allowed": True, "tool": tool_name, "egress_class": eclass,
            "step_index": step, "tainted": sess.tainted, "sensitive_read": sess.sensitive_read,
            "constrained_sink": constrained, "result": result, "scrubbed_args": scrub_obj(args),
        }
        if output_findings:
            out["output_findings"] = output_findings
        if delegation is not None:
            out["delegation"] = delegation
        confined = self._confined.pop(sess.session_id, None)
        if confined is not None:
            out["confinement"] = confined
        return out
