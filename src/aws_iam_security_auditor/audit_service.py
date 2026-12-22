from aws_iam_security_auditor.models import SecurityFinding
from aws_iam_security_auditor.aws_client import list_iam_roles, get_role_managed_policies, get_managed_policy_document, get_role_inline_policy_names, get_role_inline_policy_document
from aws_iam_security_auditor.reporting import analyze_policy

def audit_iam_roles(session: object) -> list[SecurityFinding]:
    """
    Takes an authenticated Boto3 session and returns a consolidated list of security findings from all IAM roles and their managed and inline permission polices

    Args:
        session: authenticated Boto3 session
    Returns:
        A consolidated list of security findings from all IAM roles and their managed and inline permission polices
    """
    role_dicts = list_iam_roles(session)
    roles = []
    for role in role_dicts:
        roles.append(role.get("RoleName"))

    policy_info = []
    result = []

    for role in roles:
        for man_policy in get_role_managed_policies(session, role):
            policy_arn = man_policy.get("PolicyArn")
            policy_name = man_policy.get("PolicyName")
            policy_doc = get_managed_policy_document(session, policy_arn)
            policy_info.append({"role_name":role, "policy_name":policy_name, "policy_document": policy_doc})

        for policy_name in get_role_inline_policy_names(session, role):
            policy_doc = get_role_inline_policy_document(session, role, policy_name)
            policy_info.append({"role_name": role, "policy_name": policy_name, "policy_document": policy_doc})

    for policy in policy_info:
        result.extend(analyze_policy(policy.get("role_name"), policy.get("policy_name"), policy.get("policy_document")))

    return result