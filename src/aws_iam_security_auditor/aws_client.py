import boto3


def create_aws_session(profile_name):
    """Return the Boto3 Session object

    Keyward arguments:
    profile_name -- AWS profile name
    """
    boto_session = boto3.session.Session(profile_name=profile_name)

    return boto_session

def get_aws_identity(session):
    """Return AWS identity

    Keyword arguments:
    session -- AWS Boto3 Session object
    """
    sts_client = session.client("sts")
    response = sts_client.get_caller_identity()
    return response

def list_iam_roles(session):
    """Retrieve all IAM roles from the authenticated AWS account

    Keyword arguments:
    session -- AWS Boto3 Session object
    """
    client = session.client('iam')
    paginator = client.get_paginator('list_roles')
    response_iterator = paginator.paginate()
    roles = []
    for page in response_iterator:
        roles.extend(page['Roles'])
    return roles


def get_role_managed_policies(session, role_name):
    """
    Retrieve all managed policies attached to an IAM role.

    Args:
        session: Authenticated Boto3 session.
        role_name: IAM role name.

    Returns:
        List of dictionaries containing policy names and ARNs.
    """
    iam_client = session.client("iam")
    paginator = iam_client.get_paginator('list_attached_role_policies')
    response_iterator = paginator.paginate(RoleName=role_name)

    role_managed_policies = []

    for page in response_iterator:
        attached_policies = page.get('AttachedPolicies')
        if attached_policies is not None:
            role_managed_policies.extend(attached_policies)

    return role_managed_policies

def get_managed_policy_document(session, policy_arn):
    """
    Retrieve the default version of an IAM managed policy.

    Returns:
        The policy document as a dictionary.
    """
    iam_client = session.client("iam")

    policy_response = iam_client.get_policy(PolicyArn=policy_arn)
    default_version = policy_response["Policy"]["DefaultVersionId"]

    version_response = iam_client.get_policy_version(
        PolicyArn=policy_arn,
        VersionId=default_version
    )

    return version_response["PolicyVersion"]["Document"]
  


def get_role_inline_policy_names(session, role_name):
    """
    Retrieve all inline policy names associated
    with an IAM role.

    Args:
        session: Authenticated Boto3 session.
        role_name: IAM role name.

    Returns:
        List of inline policy names.
    """
    iam_client = session.client("iam")
    paginator = iam_client.get_paginator("list_role_policies")
    response = paginator.paginate(RoleName=role_name)

    result = []
    for page in response:
        result.extend(page["PolicyNames"])

    return result
  

def get_role_inline_policy_document(
    session, role_name, policy_name
):
    """
    Retrieve an inline policy document
    associated with an IAM role.

    Args:
        session: Authenticated Boto3 session.
        role_name: IAM role name.
        policy_name: Inline policy name.

    Returns:
        Dictionary containing the policy document.
    """
    iam_client = session.client("iam")
    response = iam_client.get_role_policy(RoleName=role_name, PolicyName=policy_name)
    return response["PolicyDocument"]
  