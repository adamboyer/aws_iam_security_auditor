from aws_iam_security_auditor.models import SecurityFinding
from aws_iam_security_auditor.constants import WILD_CARD_PRINCIPLE_RISK_DESCRIPTION, CROSS_ACCOUNT_TRUST_RISK_DESCRIPTION, IAM_005, IAM_006, HIGH, REVIEW

def extract_trust_statements_from_role(role):
    """Extract trust policy information from an IAM role

    Keyword arguments:
    role -- AWS IAM role dict 
    """
    trust_policy = role['AssumeRolePolicyDocument']
    statements = trust_policy['Statement']

    if isinstance(statements, dict):
        statements = [statements]

    return statements

def analyze_role_trust(role):
    """Print trust policy information from an IAM role

    Keyword arguments:
    role -- AWS IAM role dict 
    """

    print(f"IAM Role: {role['RoleName']}")
    print("--------------------------------")

    statements = extract_trust_statements_from_role(role)

    for count, statement in enumerate(statements, start=1):
        effect = statement.get('Effect')
        principal = statement.get('Principal')
        action = statement.get('Action')
        condition = statement.get('Condition')

        print(f"Trust Statement {count}")
        print(f"\tEffect: {effect}")
        print(f"\tPrincipal: {principal}")
        print(f"\tAction: {action}")
        print(f"\tCondition: {condition}\n")

def detect_wildcard_principal(role) -> list[SecurityFinding]:
    """
    Detect trust-policy statements containing wildcard principals and return a SecurityFinding

    Args:
        role: AWS IAM role dict 
    Returns:
        A list SecurityFinding objects or empty list
    """

    role_name = role.get("RoleName")
    statements = extract_trust_statements_from_role(role)
    result = []

    for idx, statement in enumerate(statements, start=1):
        effect = statement.get("Effect", "")

        principal = statement.get("Principal", "")
        if isinstance(principal, dict):
            principal = principal.get("AWS", "")
            if isinstance(principal, list):
                if "*" in principal:
                    principal = "*"
                else:
                    principal = ""

        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        allows_assume_role = False
        action = None
        for act in actions:
            if act.lower() == "sts:assumerole":
                allows_assume_role = True
                action = act
                break

        if effect == "Allow" and principal == "*" and allows_assume_role:
            result.append(
                SecurityFinding(
                    rule_id=IAM_005,
                    severity=HIGH,
                    role_name=role_name,
                    policy_name=None,
                    statement_number=idx,
                    description=WILD_CARD_PRINCIPLE_RISK_DESCRIPTION,
                    action=action
                )
            )
    return result

def detect_cross_account_trust(role, account_id):
    """Detect IAM role trust policies that allow principals from external AWS accounts to assume the role and print warning

    Keyword arguments:
    role -- AWS IAM role dict 
    account_id -- AWS account ID
    """

    cross_account_trusts = []
    trust_statements = extract_trust_statements_from_role(role)

    for idx, statement in enumerate(trust_statements, start=1):
        effect = statement.get("Effect", "")
        if effect.lower() != "allow":
            continue 

        action = statement.get("Action", [])
        if isinstance(action, str):
            action = [action] 
        action = [act.lower() for act in action]
        if "sts:assumerole" not in action:
            continue

        principals = statement.get("Principal", [])
        if isinstance(principals, dict):
            principals = principals.get("AWS", [])

        if isinstance(principals, str):
            principals = [principals]

        for principal in principals:
            principal_account_id = extract_account_id(principal)
            if principal_account_id is None:
                continue
            if principal_account_id != account_id:
                cross_account_trusts.append((idx, principal, principal_account_id))




    for idx, principal, principal_account_id in cross_account_trusts:
        print("[REVIEW] Cross-account trust detected")
        print(f"Role: {role['RoleName']}")
        print(f"Statement: {idx}")
        print(f"Trusted principal: {principal}")
        print(f"External account: {principal_account_id}")
        print("Reason: Role trusts a principal from another AWS account.\n")

def extract_account_id(arn):
        
    account_id = None
    if not isinstance(arn, str):
        return None

    if arn.isdigit():
        if is_valid_account_id(arn):
            account_id = arn 
        else:
            return None

    else:
        arn_sections = arn.split(":")
        if not valid_arn(arn_sections):
            return None
        account_id = arn_sections[4]

    return account_id

def valid_arn(arn_sections):
    if len(arn_sections) != 6:
        return False
    if arn_sections[0] != "arn":
        return False
    if arn_sections[1] != "aws":
        return False
    if arn_sections[2] != "iam":
        return False
    if arn_sections[3] != "":
        return False
    if not is_valid_account_id(arn_sections[4]):
        return False
    resource = arn_sections[5]
    if not (resource == "root" or resource.startswith("role/") or resource.startswith("user/")):
        return False
    else:
        if resource == "root":
            pass
        elif resource.startswith("role/"):
            role_name = resource[len("role/"):]
            if len(role_name) == 0:
                return False
        else:
            role_name = resource[len("user/"):]
            if len(role_name) == 0:
                return False
    return True

def is_valid_account_id(value):
    return (
        isinstance(value, str)
        and len(value) == 12
        and value.isascii()
        and value.isdecimal()
    )
