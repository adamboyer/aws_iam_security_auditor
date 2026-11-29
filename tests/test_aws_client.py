from unittest.mock import MagicMock, patch

from aws_iam_security_auditor.aws_client import create_aws_session, get_aws_identity, list_iam_roles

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



