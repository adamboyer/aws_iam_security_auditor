
import argparse
import boto3
import sys
import textwrap
from pathlib import Path
from aws_iam_security_auditor.exceptions import InvalidOutputPath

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
    parser.add_argument("-p", "--profile", required=True)
    parser.add_argument("-o", "--output", required=False)
    args = parser.parse_args()

    output_file_path = None

    if args.output != None:
        output_file_path = validate_output_file_path(args.output)
    else:
        Path("./reports").mkdir(parents=False, exist_ok=True)
        return {"profile":args.profile, "output":Path("./reports/findings.json")}
    result = {"profile":args.profile, "output":output_file_path}

    return result
    

def validate_output_file_path(output_file_path: str):
    """
    Takes file path as string and returns Path object

    Args:
        output_file_path: the file path where to write the json file
    Returns:
        A file Path object or None if invalid directory
    """ 
    try:
        file_path = Path(output_file_path)
        if file_path.parent.exists() == False:
            raise InvalidOutputPath(f"All directories in the --output path must already exist, you provided {output_file_path}")
    except Exception:
            raise InvalidOutputPath(f"All directories in the --output path must already exist, you provided {output_file_path}")

    return file_path

def display_identity(identity):
    """Print formated string of identity's Account, ARN, and User ID

    Keyword arguments:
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
    """Print formated string of the IAM role inventory

    Keyward arguments:
    roles -- list of AWS roles 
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
        args = parse_arguments()
        profile = args.get("profile")
        aws_session = create_aws_session(profile)
        identity = get_aws_identity(aws_session)
        display_identity(identity)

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

    except InvalidOutputPath as e:
        print(str(e))
        sys.exit(1)