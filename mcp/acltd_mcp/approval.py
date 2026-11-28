"""Human approval gate for mutating/sensitive MCP tools (reference).

Rules:

* The approver NEVER comes from tool arguments, which the model writes. It
  comes from an MCP elicitation answered in the client UI by a human.
* Each tool first declares a plan (scope, reads, writes, witness head, state
  digest). The human sees the plan and must type its 8-character code. The
  code is the SHA256 of the canonical plan, so approving one plan cannot
  authorise a different one.
* Just before executing, under the ledger lock, the plan is recomputed. If the
  witness head or anything else in the plan changed, execution is refused.
* A client without elicitation support gets an error: no approval, no action.

Trust assumption: the MCP client (host application) relays the elicitation to
a human faithfully. A client that auto-accepts, or an agent that controls the
client UI, defeats this gate; that is outside what a server can verify.
"""
from __future__ import annotations

import hashlib
import hmac
import json

from pydantic import BaseModel, Field

from acltd_reference._core import checkpoint, ledger


class Approval(BaseModel):
    approver: str = Field(description="Name of the responsible human (single line)")
    confirm_code: str = Field(description="Type the 8-character plan code shown in the message")


class ApprovalRefused(Exception):
    pass


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def plan_code(plan: dict) -> str:
    return hashlib.sha256(canonical(plan).encode("ascii")).hexdigest()[:8].upper()


def approval_message(plan: dict) -> str:
    return ("ACLTD reference: human approval required.\n"
            "No action happens unless you approve. external_action_allowed stays 0.\n\n"
            + json.dumps(plan, indent=1, sort_keys=True, ensure_ascii=True)
            + "\n\nTo approve, enter your name and the code: " + plan_code(plan)
            + "\nDecline or cancel to refuse.")


def check_approval(approval, plan: dict) -> str:
    """Return the validated approver text or raise ApprovalRefused."""
    data = getattr(approval, "data", None)
    if getattr(approval, "action", None) != "accept" or data is None:
        raise ApprovalRefused("human approval not given (declined or cancelled)")
    if not hmac.compare_digest(data.confirm_code.strip().upper().encode("ascii", "replace"),
                               plan_code(plan).encode("ascii")):
        raise ApprovalRefused("confirmation code does not match the declared plan")
    approver = data.approver
    try:
        ledger.approval_text(approver)
    except ledger.LedgerError as e:
        raise ApprovalRefused(str(e)) from None
    if any(m in approver.upper() for m in checkpoint.RESERVED_MARKERS):
        raise ApprovalRefused("approver contains a reserved ACLTD marker")
    return approver
