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


    
