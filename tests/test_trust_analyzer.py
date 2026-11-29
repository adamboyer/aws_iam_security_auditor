from textwrap import dedent

from aws_iam_security_auditor.trust_analyzer import *

def test_extract_trust_statements_from_role():
    #Arrange
    mock_role = {
        "AssumeRolePolicyDocument" : {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole"
            }
        }
    }

    #Act
    result = extract_trust_statements_from_role(mock_role)

    #Assert
    assert result == [
        {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole"
        }
    ]

def test_analyze_role_trust(capsys):
    #Arrange
    mock_role = {
        "RoleName": "TestRole",
        "AssumeRolePolicyDocument" : {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole"
            }
        }
    }

    #Act
    analyze_role_trust(mock_role)

    #Assert
    captured = capsys.readouterr()

    assert captured.out == dedent("""\
        IAM Role: TestRole
        --------------------------------
        Trust Statement 1
        \tEffect: Allow
        \tPrincipal: *
        \tAction: sts:AssumeRole
        \tCondition: None

    """)

def test_detect_wildcard_principal(capsys):
    #Arrange
    mock_roles = [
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

    #Act
    for role in mock_roles:
        detect_wildcard_principal(role)

    #Assert
    captured = capsys.readouterr()

    assert captured.out == dedent("""\
        [WARNING] Wildcard principal detected
        Role: FakeRole1
        Statement: 1
        Reason: Role trust policy permits a wildcard principal.

        [WARNING] Wildcard principal detected
        Role: FakeRole2
        Statement: 1
        Reason: Role trust policy permits a wildcard principal.

        [WARNING] Wildcard principal detected
        Role: FakeRole3
        Statement: 1
        Reason: Role trust policy permits a wildcard principal.

    """)
    


    
