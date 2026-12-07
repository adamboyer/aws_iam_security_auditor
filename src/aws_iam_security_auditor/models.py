
from dataclasses import dataclass


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    severity: str
    role_name: str
    policy_name: str
    statement_number: int
    description: str
    action: str | None = None
  