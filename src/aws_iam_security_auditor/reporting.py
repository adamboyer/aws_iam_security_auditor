from aws_iam_security_auditor.constants import IAM_004, IAM_001, REVIEW, HIGH, HIGH_RISK_IAM_ACTIONS, FULL_ADMIN_ACCESS_RISK_DESCRIPTION
from aws_iam_security_auditor.models import SecurityFinding

def build_high_risk_iam_findings( role_name: str, policy_name: str, matches: list):
    """
    Build SecurityFinding object for high risk findings

    Args:
        role_name: IAM role name
        policy_name: IAM policy name
        matches:  list of dictionaries with iam_action as key and description of why the iam_action is risky

    Returns:
        list of high risk SecurityFinding objects or empty list
    """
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

def build_full_admin_findings( role_name: str, policy_name: str, matches: list):
    """
    Build SecurityFinding object for full admin findings

    Args:
        role_name: IAM role name
        policy_name: IAM policy name
        matches:  list of matching statement numbers

    Returns:
        list of full admin SecurityFinding objects or empty list
    """
    result = []

    for statement_num  in matches:
        result.append(
            SecurityFinding(
                rule_id=IAM_001,
                severity=HIGH,
                role_name=role_name,
                policy_name=policy_name,
                statement_number=statement_num,
                description=FULL_ADMIN_ACCESS_RISK_DESCRIPTION,
                action=None
            )
        )

    return result
    
