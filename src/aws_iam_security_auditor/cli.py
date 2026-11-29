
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

from aws_iam_security_auditor.aws_client import create_aws_session, get_aws_identity, list_iam_roles
from aws_iam_security_auditor.trust_analyzer import detect_wildcard_principal

def parse_arguments():
    """Return -p/--profile commandline argument as a string"""
    parser = argparse.ArgumentParser(description="AWS IAM SECURITY AUDITOR")
    parser.add_argument("-p","--profile", required=True)
    args = parser.parse_args()
    return args.profile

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
        # display_identity(identity)

        roles = list_iam_roles(aws_session)
        # display_iam_roles(roles)

        # for role in roles:
        #     analyze_role_trust(role)

        synthetic_roles = [
            {
                "RoleName": "FakeRole1",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "sts:AssumeRole"
                        }
                    ]
                }
            },
            {
                "RoleName": "FakeRole2",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "*"},
                            "Action": "STS:ASSUMEROLE"
                        }
                    ]
                }
            },
            {
                "RoleName": "FakeRole3",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": ["qwerqwerqwer", "*"]},
                            "Action": ["sts:TagSession", "sts:AssumeRole"]
                        }
                    ]
                }
            },
            {
                "RoleName": "FakeRole4",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "sts:TagSession"
                        }
                    ]
                }
            },
            {
                "RoleName": "FakeRole5",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "sts:AssumeRole"
                        }
                    ]
                }
            },
            {
                "RoleName": "FakeRole5",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole"
                        }
                    ]
                }
            }
        ]

        # for rol in synthetic_roles:
        #     detect_wildcard_principal(rol)

        detect_wildcard_principal(role)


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
