from aws_iam_security_auditor.constants import IAM_004, REVIEW, HIGH_RISK_IAM_ACTIONS
from aws_iam_security_auditor.models import SecurityFinding

def build_high_risk_iam_findings( role_name: str, policy_name: str, matches: list):
    result = []

    for statement_num, iam_action in matches:
        result.append(
            SecurityFinding(
                rule_id=IAM_004,
                severity=REVIEW,
                role_name=role_name,
                policy_name=policy_name,
                statement_number=statement_num,
                description=HIGH_RISK_IAM_ACTIONS[iam_action.lower()],
                action=iam_action
            )
        )

    return result

