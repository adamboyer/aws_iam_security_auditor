
"""
Project: AWS IAM Security Auditor
Lab 1.1A: AWS Identity Inspector

Objective:
    Build a CLI application that connects to AWS using a named
    AWS CLI profile and retrieves the caller's identity.

Requirements:
    1. Accept an AWS profile using --profile.
    2. Create a Boto3 session using that profile.
    3. Create an STS client.
    4. Call GetCallerIdentity.
    5. Display Account, Arn, and UserId.
    6. Handle authentication and profile errors gracefully.

Security:
    - Never hardcode AWS credentials.
    - Never print access keys or session tokens.
    - Never silently fall back to another AWS profile.
"""

import argparse
import boto3
import sys
import textwrap

from botocore.exceptions import (
    ProfileNotFound,
    NoCredentialsError,
    PartialCredentialsError,
    ClientError,
)


def parse_arguments():
    """Return -p/--profile commandline argument as a string"""
    parser = argparse.ArgumentParser(description="AWS IAM SECURITY AUDITOR")
    parser.add_argument("-p","--profile", required=True)
    args = parser.parse_args()
    return args.profile


def create_aws_session(profile_name):
    """Return the Boto3 Session object

    Keyward arguments:
    profile_name -- AWS profile name
    """
    boto_session = boto3.session.Session(profile_name=profile_name)

    return boto_session


def get_aws_identity(session):
    """Return AWS identity

    Keyward arguments:
    session -- AWS Boto3 Session object
    """
    sts_client = session.client("sts")
    response = sts_client.get_caller_identity()
    return response


def display_identity(identity):
    """Print formated string of identity's Account, ARN, and User ID

    Keyward arguments:
    identity -- AWS Boto3 Identity object
    """

    account = identity["Account"]
    arn = identity["Arn"]
    user_id = identity["UserId"]
    result = """
        AWS Identity Inspector
        ----------------------
        Account: {0}
        ARN: {1}
        User ID: {2}
    """.format(account, arn, user_id)
    print(textwrap.dedent(result))


def list_iam_roles(session):
    """
    Retrieve all IAM roles from the authenticated AWS account.

    Requirements:
        - Create an IAM client from the provided session.
        - Use a paginator for the ListRoles operation.
        - Retrieve every page of results.
        - Return a collection of role dictionaries.

    Documentation:
        https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/paginator/ListRoles.html

    Security:
        - Perform read-only operations.
        - Do not modify roles or policies.
    """
    client = session.client('iam')
    paginator = client.get_paginator('list_roles')
    response_iterator = paginator.paginate()
    roles = []
    for page in response_iterator:
        roles.extend(page['Roles'])
    return roles
    
def display_iam_roles(roles):
    """
    Display the IAM role inventory.

    Requirements:
        - Display each role's name.
        - Display each role's ARN.
        - Display each role's creation date.
        - Display the total number of roles.
        - Handle an empty list gracefully.

    Documentation:
        https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/client/list_roles.html
    """

    print("AWS IAM Role Inventory")
    print("----------------------")
    for role in roles:
        print(f"Role: {role['RoleName']}")
        print(f"ARN: {role['Arn']}")
        print(f"Created: {role['CreateDate']}\n")
    if len(roles) == 0:
        print("No IAM roles found.")
    print(f"Total IAM roles: {len(roles)}")


def main():
    try:
        profile = parse_arguments()
        aws_session = create_aws_session(profile)
        identity = get_aws_identity(aws_session)
        display_identity(identity)

        #New step
        roles = list_iam_roles(aws_session)
        display_iam_roles(roles)


    except ProfileNotFound:
        print("Profile '{0}' could not be found".format(profile), file=sys.stderr)
        sys.exit(1)

    except NoCredentialsError:
        print("Credintials could not be found for profile '{0}'".format(profile), file=sys.stderr)
        sys.exit(1)

    except PartialCredentialsError as e:
        print(f"AWS credential configuration errored with code: {e}", file=sys.stderr)
        sys.exit(1)

    except ClientError as e:
        print(f"AWS client errored with code: {e.response['Error']['Code']}", file=sys.stderr)
        sys.exit(1)




if __name__ == "__main__":
    main()
