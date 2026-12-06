from aws_iam_security_auditor.constants import HIGH_RISK_IAM_ACTIONS

def detect_full_administrative_access(policy_document):
    """
    Identify policy statements that allow
    all actions against all resources.

    Args:
        policy_document: IAM permissions policy dictionary.

    Returns:
        List of matching statement numbers.
    """
    access_statement = normalize_access_statement(policy_document.get('Statement', []))
    result = [] 

    for idx, statement in enumerate(access_statement, start=1):
        effect = statement['effect']
        if effect != 'allow':
            continue

        action = statement['action']
        if "*" not in action:
            continue

        resource = statement['resource']
        if "*" not in resource:
            continue
        result.append(idx)

    return result

def normalize_access_statement(access_statement):
    if not isinstance(access_statement, list):
        access_statement = [access_statement]

    result = []

    for statement in access_statement:
        effect = statement['Effect'].lower()
        action = statement['Action']
        if isinstance(action, str):
            action = [action]
        
        resource = statement['Resource']
        if isinstance(resource, str):
            resource = [resource]
        result.append({"effect": effect, "action": action, "resource": resource})

    return result



def detect_service_level_wildcards(policy_document):
    """
    Identify Allow statements containing service-wide
    wildcard actions, such as iam:* or s3:*.

    Args:
        policy_document: IAM permissions policy dictionary.

    Returns:
        List of tuples containing:
        (statement_number, wildcard_action)
    """
    access_statement = normalize_access_statement(policy_document.get("Statement", []))
    result = []

    for idx, statement in enumerate(access_statement, start=1):
        effect = statement['effect']
        if effect != "allow":
            continue
        for action in statement['action']:
            if is_service_level_wildcard(action):
                result.append((idx, action))

    return result

def is_service_level_wildcard(action_str):
    if isinstance(action_str, str):
        action_parts = action_str.split(":")
        if len(action_parts) == 2:
            return action_parts[0] != "" and action_parts[1] == "*"
    return False
  


def detect_broad_resource_permissions(policy_document):
    """
    Identify Allow statements using unrestricted
    resource scopes.

    Args:
        policy_document: IAM permissions policy dictionary.

    Returns:
        List of statement numbers containing
        Resource: "*".
    """
    access_statement = normalize_access_statement(policy_document.get("Statement", []))

    result = []
    for idx, statement in enumerate(access_statement, start=1):
        effect = statement['effect']
        if effect != 'allow':
            continue

        if "*" in statement['resource']:
            result.append(idx)

    return result



def detect_high_risk_iam_actions(policy_document):
    """
    Identify Allow statements containing
    high-risk IAM actions.

    Args:
        policy_document: IAM permissions policy dictionary.

    Returns:
        List of tuples:
        (statement_number, risky_action)
    """
    access_statement = normalize_access_statement(policy_document.get("Statement", []))
   
    matches = set()
    result = [] 

    for idx, statement in enumerate(access_statement, start=1):
        if statement['effect'] != 'allow':
            continue

        for action in statement['action']:
            if action.lower() in HIGH_RISK_IAM_ACTIONS:
                if (idx, action.lower()) not in matches:
                    matches.add((idx, action.lower()))
                    result.append((idx, action))

    return result