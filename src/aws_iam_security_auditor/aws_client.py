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