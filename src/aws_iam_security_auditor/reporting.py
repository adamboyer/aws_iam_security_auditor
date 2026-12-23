from aws_iam_security_auditor.constants import *
from aws_iam_security_auditor.models import SecurityFinding
from aws_iam_security_auditor.policy_analyzer import detect_high_risk_iam_actions, detect_full_administrative_access, detect_service_level_wildcards, detect_broad_resource_permissions
import json
from pathlib import Path

def build_high_risk_iam_findings(role_name: str, policy_name: str, matches: list):
    """
    Build SecurityFinding object for high risk findings

    Args:
        role_name: IAM role name
        policy_name: IAM policy name
        matches:  list of tuples (statement_number, iam_action)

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

def build_full_admin_findings(role_name: str, policy_name: str, matches: list):
    """
    Build SecurityFinding objects for full admin findings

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
    
def build_service_wildcard_findings(role_name: str, policy_name: str, matches: list):
    """
    Build SecurityFinding objects for service wildcard findings

    Args:
        role_name: IAM role name
        policy_name: IAM policy name
        matches: list of (statement_number, iam_action)
    
    Returns:
        list of service wildcard SecurityFinding objects or empty list
    """
    result = []

    for statement_num, iam_action in matches:
        result.append(
            SecurityFinding(
                rule_id=IAM_002,
                severity=REVIEW,
                role_name=role_name,
                policy_name=policy_name,
                statement_number=statement_num,
                description=SERVICE_WILDCARD_RISK_DESCRIPTION,
                action=iam_action
            )
        )

    return result

def build_broad_resource_findings(role_name: str, policy_name: str, matches: list):
    """
    Build SecurityFinding objects for broad resource findings

    Args:
        role_name: IAM role name
        policy_name: IMA policy name
        matches: list of matching statement numbers

    Returns:
        list of broad resource SecurityFinding objects or empty list
    """
    result = []

    for statement_num in matches:
        result.append(
            SecurityFinding(
                rule_id=IAM_003,
                severity=REVIEW,
                role_name=role_name,
                policy_name=policy_name,
                statement_number=statement_num,
                description=BROAD_RESOURCE_RISK_DESCRIPTION,
                action=None
            )
        )

    return result

def build_wildcard_principal_findings(role_name: str, matches: list):
    """
    Build SecurityFinding objects for wildcard pricipal findings

    Args:
        role_name: IAM role name
        matches: list of (statement_number, action)

    Returns:
        list of wildcard principal SecurityFinding objects or emptyList
    """
    result = []

    for statement_num, action in matches:
        result.append(
            SecurityFinding(
                rule_id=IAM_005,
                severity=HIGH,
                role_name=role_name,
                policy_name="AssumeRolePolicy",
                statement_number=statement_num,
                description=WILD_CARD_PRINCIPLE_RISK_DESCRIPTION,
                action=action
            )
        )

    return result

def build_cross_account_trust_findings(role_name: str, matches: list) -> list[SecurityFinding]:
    """
    Build SecurityFinding objects for cross account trust findings

    Args:
        role_name: IAM role name
        account: AWS account ID
        matches: list of (statement_number, principal, principal_account_id, action)

    Returns:
        list of cross account trust SecurityFinding objects or empty list 
    """
    result = []
    for statement_number, principal, principal_account, action in matches:
        result.append(
            SecurityFinding(
                rule_id=IAM_006,
                severity=REVIEW,
                role_name=role_name,
                policy_name="AssumeRolePolicy",
                statement_number=statement_number,
                description=CROSS_ACCOUNT_TRUST_RISK_DESCRIPTION.format(principal=principal, account_id=principal_account),
                action=action
            )
        )

    return result

def analyze_policy(role_name: str, policy_name: str, policy_document: dict):
    """
    Utilizes all four detection rules to build a consolidated list of Security findings

    Args:
        role_name: IAM role name
        policy_name: IAM policy name
        policy_document: IAM policy document

    Returns:
        list of consolidated SecurityFinging objects or empty list
    """
    result = []

    full_admin_findings = build_full_admin_findings(
        role_name,
        policy_name,
        detect_full_administrative_access(policy_document)
    )
    result.extend(full_admin_findings)

    service_wildcard_findings = build_service_wildcard_findings(
        role_name,
        policy_name,
        detect_service_level_wildcards(policy_document)
    )
    result.extend(service_wildcard_findings)

    broad_resource_findings = build_broad_resource_findings(
        role_name,
        policy_name,
        detect_broad_resource_permissions(policy_document)
    )
    result.extend(broad_resource_findings)

    high_risk_findings = build_high_risk_iam_findings(
        role_name, 
        policy_name, 
        detect_high_risk_iam_actions(policy_document)
    )
    result.extend(high_risk_findings)

    return result

def export_findings_to_json(findings: list, ouput_file_path: str):
    """
    Itterates over all findings and writes them to a json file
    Args:
        findings: list of SecurityFinding objects
        ouput_file_path: destination path with filename (eg. /reports/findings.json)
    Returns:
        the file path of the JSON file created or None if the directory provided doesn't exist
    """
    result = []
    for finding in findings:
        result.append(
            {
               "rule_id": finding.rule_id,
               "severity": finding.severity,
               "role_name": finding.role_name,
               "policy_name": finding.policy_name,
               "statement_number": finding.statement_number,
               "description": finding.description,
               "action": finding.action
            }
        )

    file_path = Path(ouput_file_path)

    with open(file_path, "w") as f:
        f.write(json.dumps(result, indent=4))

    return file_path 
