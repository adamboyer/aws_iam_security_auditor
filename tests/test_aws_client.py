from unittest.mock import MagicMock, patch

from aws_iam_security_auditor.aws_client import *

def test_create_aws_session():
    #Arrange
    profile_name = "test-profile"

    with patch (
        "aws_iam_security_auditor.aws_client.boto3.session.Session"
    ) as mock_session_constructor:

        #Act
        result = create_aws_session(profile_name);

        #Assert
        mock_session_constructor.assert_called_once_with(
            profile_name=profile_name
        )

        assert result is mock_session_constructor.return_value

def test_get_aws_identity():
    #Arrange
    mock_session = MagicMock()
    mock_sts_client = MagicMock()

    mock_session.client.return_value = mock_sts_client

    expected_identity = {
        "Account": "111222333444",
        "Arn": "arn:aws:iam::111222333444:user/TestUser",
        "UserId": "test_user"
    }

    mock_sts_client.get_caller_identity.return_value = expected_identity


    #Act
    result = get_aws_identity(mock_session)

    #Assert
    mock_session.client.assert_called_once_with("sts")
    mock_sts_client.get_caller_identity.assert_called_once_with()

    assert result == expected_identity

def test_list_iam_roles():
    #Arrange
    mock_session = MagicMock()
    mock_iam_client = MagicMock()
    mock_paginator = MagicMock()

    expected_roles = [
        {"RoleName": "Role1"},
        {"RoleName": "Role2"},
        {"RoleName": "Role3"}
    ]


    mock_session.client.return_value = mock_iam_client
    mock_iam_client.get_paginator.return_value = mock_paginator
    mock_paginator.paginate.return_value = iter([
        {"Roles": [{"RoleName": "Role1"}]},
        {
            "Roles": [
                {"RoleName": "Role2"},
                {"RoleName": "Role3"}
            ]
        },
    ])

    #Act
    result = list_iam_roles(mock_session)

    #Assert
    mock_session.client.assert_called_once_with("iam")
    mock_iam_client.get_paginator.assert_called_once_with("list_roles")
    mock_paginator.paginate.assert_called_once_with()

    assert result == expected_roles

def test_get_role_manage_policies():
    #Arrange
    mock_session = MagicMock()
    mock_role_name = "FakeRole"
    mock_iam_client = MagicMock()
    mock_paginator = MagicMock()
    
    mock_paginator.paginate.return_value = iter([
        {
            'AttachedPolicies': [
                {
                    'PolicyName': 'FakePolicy1',
                    'PolicyArn': 'arn:aws:iam::111222333444:policy/FakePolicy1'
                },
            ]
        },
        {
            'AttachedPolicies': [
                {
                    'PolicyName': 'FakePolicy2',
                    'PolicyArn': 'arn:aws:iam::111222333444:policy/FakePolicy2'
                },
            ]
        }
    ])

    mock_session.client.return_value = mock_iam_client
    mock_iam_client.get_paginator.return_value = mock_paginator

    expected_value = [
        {
            'PolicyName': 'FakePolicy1',
            'PolicyArn': 'arn:aws:iam::111222333444:policy/FakePolicy1'
        },
        {
            'PolicyName': 'FakePolicy2',
            'PolicyArn': 'arn:aws:iam::111222333444:policy/FakePolicy2'
        }
    ]

    #Act
    result = get_role_managed_policies(mock_session, mock_role_name)

    #Assert
    mock_session.client.assert_called_once_with("iam")
    mock_iam_client.get_paginator.assert_called_once_with("list_attached_role_policies")
    mock_paginator.paginate.assert_called_once_with(RoleName=mock_role_name)

    assert result == expected_value

def test_get_role_manage_policies_empty():
    #Arrange
    mock_session = MagicMock()
    mock_role_name = "FakeRole"
    mock_iam_client = MagicMock()
    mock_paginator = MagicMock()
    
    mock_paginator.paginate.return_value = iter([
        {"AttachedPolicies": []}
    ])

    mock_session.client.return_value = mock_iam_client
    mock_iam_client.get_paginator.return_value = mock_paginator


    #Act
    result = get_role_managed_policies(mock_session, mock_role_name)

    #Assert
    mock_session.client.assert_called_once_with("iam")
    mock_iam_client.get_paginator.assert_called_once_with("list_attached_role_policies")
    mock_paginator.paginate.assert_called_once_with(RoleName=mock_role_name)

    assert result == []

def test_get_managed_policy_document():
    #Arrange
    mock_session = MagicMock()
    mock_policy_arn = "arn:aws:iam::111222333444:policy/FakePolicy1"
    mock_iam_client = MagicMock()
    mock_session.client.return_value = mock_iam_client

    mock_iam_client.get_policy.return_value = {
        "Policy": {
            "PolicyName": "FakePolicy",
            "DefaultVersionId": "v3"
        }
    }

    mock_iam_client.get_policy_version.return_value = {
        'PolicyVersion': {
            "Document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject"],
                        "Resource": "*"
                    }
                ]
            }
        }
    }

    expected_result = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": "*"
            }
        ]
    }

    #Act
    result = get_managed_policy_document(mock_session, mock_policy_arn)

    #Assert
    mock_session.client.assert_called_once_with("iam")
    mock_iam_client.get_policy.assert_called_once_with(PolicyArn=mock_policy_arn)
    mock_iam_client.get_policy_version.assert_called_once_with(PolicyArn=mock_policy_arn, VersionId="v3")

    assert result == expected_result


def test_get_role_inline_policy_names():
    #Arrange
    mock_session = MagicMock()
    mock_iam_client = MagicMock()
    mock_paginator = MagicMock()
    mock_response = iter([
        {
            "PolicyNames": [
                "FakePolicy1",
                "FakePolicy2",
            ]
        },
        {
            "PolicyNames": [
                "FakePolicy3"
            ]
        }
    ])
    expected_result = ["FakePolicy1", "FakePolicy2", "FakePolicy3"]

    mock_session.client.return_value = mock_iam_client
    mock_iam_client.get_paginator.return_value = mock_paginator
    mock_paginator.paginate.return_value = mock_response

    #Act
    result = get_role_inline_policy_names(mock_session, "FakeRole1")

    #Assert
    mock_session.client.assert_called_once_with("iam")
    mock_iam_client.get_paginator.assert_called_once_with("list_role_policies")
    mock_paginator.paginate.assert_called_once_with(RoleName="FakeRole1")

    assert result == expected_result


def test_get_role_inline_policy_document():
    #Arrange
    mock_session = MagicMock()
    mock_iam_client = MagicMock()
    mock_role_name = "FakeRole1"
    mock_policy_name = "FakePolicy1"
    expected_result = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": "*"
            }
        ]
    }

    mock_response = {
        "RoleName": mock_role_name,
        "PolicyName": mock_policy_name,
        "PolicyDocument": expected_result
    }

    mock_session.client.return_value = mock_iam_client
    mock_iam_client.get_role_policy.return_value = mock_response

    #Act
    result = get_role_inline_policy_document(mock_session, mock_role_name, mock_policy_name)

    #Assert
    mock_session.client.assert_called_once_with("iam")
    mock_iam_client.get_role_policy.assert_called_once_with(RoleName=mock_role_name, PolicyName=mock_policy_name)

    assert result == expected_result