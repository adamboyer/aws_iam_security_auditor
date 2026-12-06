from aws_iam_security_auditor.policy_analyzer import *

from unittest.mock import MagicMock, patch

def test_detect_full_administrative_access_single_statement():
    #Arrange
    mock_policy_doc = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }
    }

    #Act
    result = detect_full_administrative_access(mock_policy_doc)

    #Assert
    assert result == [1]

def test_detect_full_administrative_access_statement_list():
    #Arrange
    mock_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
            },
            {
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*"
            },
            {
            "Effect": "Allow",
            "Action": ["*"],
            "Resource": "*"
            },
            {
            "Effect": "Allow",
            "Action": "s3:*",
            "Resource": "*"
            },
            {
            "Effect": "Allow",
            "Action": "*",
            "Resource": ["*"]
            },
            {
            "Effect": "Allow",
            "Action": "*",
            "Resource": "s3:*"
            },
            {
            "Effect": "Allow",
            "Action": ["s3:*","*"],
            "Resource": "*"
            },
            {
            "Effect": "Allow",
            "Action": "*",
            "Resource": ["s3:*","*"]
            }
        ]
    }

    #Act
    result = detect_full_administrative_access(mock_policy_doc)

    #Assert
    assert result == [1,3,5,7,8]

def test_detect_full_administrative_access_empty():
    assert detect_full_administrative_access({
        "Statement": []
    }) == []

def test_detect_service_level_wildcards():
    #Arrange
    mock_policy_doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:*", "s3:GetObject", "ec2:*", "*", "s3:Get*"],
                "Resource": "*"
            },
            {
                "Effect": "Deny",
                "Action": "kms:*",
                "Resource": "*"
            }
        ]
    }

    expected_result = [
        (1, "iam:*"),
        (1, "ec2:*")
    ]

    #Act
    result = detect_service_level_wildcards(mock_policy_doc)

    #Assert
    assert result == expected_result

def test_detect_service_level_wildcards_with_single_statement():
    #Arrange
    mock_policy_doc = {
        "Statement": {
            "Effect": "Allow",
            "Action": ["iam:*", "s3:GetObject", "ec2:*", "*", "s3:Get*"],
            "Resource": "*"
        }
    }
    expected_result = [
        (1, "iam:*"),
        (1, "ec2:*")
    ]

    #Act
    result = detect_service_level_wildcards(mock_policy_doc)

    #Assert
    assert result == expected_result

def test_detect_service_level_wildcards_with_invalid_service_prefix():
    #Arrange
    mock_policy_doc = {
        "Statement": {
            "Effect": "Allow",
            "Action": [":*"],
            "Resource": "*"
        }
    }
    expected_result = []

    #Act
    result = detect_service_level_wildcards(mock_policy_doc)

    #Assert
    assert result == expected_result

def test_detect_service_level_wildcards_with_string_action():
    # Arrange
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": "kms:*",
            "Resource": "*"
        }
    }

    # Act
    result = detect_service_level_wildcards(policy)

    # Assert
    assert result == [(1, "kms:*")]


def test_detect_broad_resource_permissions():
    #Arrange
    mock_policy_doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "kms:*",
                "Resource": "*"
            },
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::example-bucket/*"
            },
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": ["arn:aws:s3:::example-bucket/*", "*"]
            }
        ]
    }

    expected_result = [1,4]

    #Act
    result = detect_broad_resource_permissions(mock_policy_doc)

    #Assert
    assert result == expected_result

def test_detect_high_risk_iam_actions():
    #Arrange
    mock_policy_doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "iam:PassRole",
                    "IAM:PASSROLE",
                    "s3:GetObject",
                    "iam:CreateAccessKey"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Deny",
                "Action": "iam:AttachRolePolicy",
                "Resource": "*"
            }
        ]
    }

    expected_result = [
        (1, "iam:PassRole"),
        (1, "iam:CreateAccessKey")
    ]

    #Act
    result = detect_high_risk_iam_actions(mock_policy_doc)

    #Assert
    assert result == expected_result