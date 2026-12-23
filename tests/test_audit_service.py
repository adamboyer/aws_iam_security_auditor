from aws_iam_security_auditor.models import SecurityFinding
from aws_iam_security_auditor.audit_service import audit_iam_roles
from botocore.exceptions import ClientError
from unittest.mock import MagicMock, patch, call
import pytest

def test_audit_iam_roles_with_one_managed_policy():
    #Arrange
    mock_session = MagicMock()
    mock_policy_document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "lambda:InvokeFunction",
                    "iam:PassRole"
                ],
                "Resource": "*"
            }
        ]
    }
    mock_role_name = "MockRole"
    mock_role_names = [
        {"RoleName": mock_role_name}
    ]
    mock_managed_policies = [
        {
            "PolicyName": "MockPolicy",
            "PolicyArn": "arn:aws:iam::123456789012:policy/MockPolicy"
        }
    ]
    with (
        patch("aws_iam_security_auditor.audit_service.list_iam_roles") as mock_list_iam_roles,
        patch("aws_iam_security_auditor.audit_service.get_role_managed_policies") as mock_get_role_managed_policies,
        patch("aws_iam_security_auditor.audit_service.get_managed_policy_document") as mock_get_managed_policy_document,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_names") as mock_get_role_inline_policy_names,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_document") as mock_get_role_inline_policy_document
    ):
        mock_list_iam_roles.return_value = mock_role_names 
        mock_get_role_managed_policies.return_value = mock_managed_policies
        mock_get_managed_policy_document.return_value = mock_policy_document
        mock_get_role_inline_policy_names.return_value = []
        expected_result = [
            SecurityFinding(
                rule_id='IAM-003', 
                severity='REVIEW', 
                role_name='MockRole', 
                policy_name='MockPolicy', 
                statement_number=1, 
                description='Policy statement allows access to all resources.',
                action=None
            ), 
            SecurityFinding(
                rule_id='IAM-004', 
                severity='REVIEW', 
                role_name='MockRole', 
                policy_name='MockPolicy', 
                statement_number=1, 
                description='Can pass privileged IAM roles to AWS services', 
                action='iam:PassRole'
            )
        ]

        #Act
        result = audit_iam_roles(mock_session)

        #Assert
        mock_list_iam_roles.assert_called_once_with(mock_session)
        mock_get_role_managed_policies.assert_called_once_with(mock_session, mock_role_name)
        mock_get_managed_policy_document.assert_called_once_with(mock_session, mock_managed_policies[0].get("PolicyArn"))
        mock_get_role_inline_policy_names.assert_called_once_with(mock_session, mock_role_name)
        mock_get_role_inline_policy_document.assert_not_called()
        assert result == expected_result 


def test_audit_iam_roles_with_one_inline_policy():
    #Arrange
    mock_session = MagicMock()    
    mock_policy_document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "lambda:InvokeFunction",
                    "iam:PassRole"
                ],
                "Resource" : "*"
            }
        ]
    }
    mock_role_name = "MockRole"
    mock_role_names = [
        {"RoleName": mock_role_name}
    ]
    mock_policy_names = ["MockPolicy"]

    with (
        patch("aws_iam_security_auditor.audit_service.list_iam_roles") as mock_list_iam_roles,
        patch("aws_iam_security_auditor.audit_service.get_role_managed_policies") as mock_get_role_managed_policies,
        patch("aws_iam_security_auditor.audit_service.get_managed_policy_document") as mock_get_managed_policy_document,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_names") as mock_get_role_inline_policy_names,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_document") as mock_get_role_inline_policy_document,
    ):
        mock_list_iam_roles.return_value = mock_role_names
        mock_get_role_managed_policies.return_value = []
        mock_get_role_inline_policy_names.return_value = mock_policy_names
        mock_get_role_inline_policy_document.return_value = mock_policy_document
        expected_result = [
            SecurityFinding(
                rule_id='IAM-003', 
                severity='REVIEW', 
                role_name='MockRole', 
                policy_name='MockPolicy', 
                statement_number=1, 
                description='Policy statement allows access to all resources.',
                action=None
            ), 
            SecurityFinding(
                rule_id='IAM-004', 
                severity='REVIEW', 
                role_name='MockRole', 
                policy_name='MockPolicy', 
                statement_number=1, 
                description='Can pass privileged IAM roles to AWS services', 
                action='iam:PassRole'
            )
        ]

        #Act
        result = audit_iam_roles(mock_session)

        #Assert
        mock_list_iam_roles.assert_called_once_with(mock_session)
        mock_get_role_managed_policies.assert_called_once_with(mock_session, mock_role_name)
        mock_get_managed_policy_document.assert_not_called()
        mock_get_role_inline_policy_names.assert_called_once_with(mock_session, mock_role_name)
        mock_get_role_inline_policy_document.assert_called_once_with(mock_session, mock_role_name, mock_policy_names[0])

        assert result == expected_result

# Multiple roles	Findings retain the correct role and policy names
def test_audit_iam_roles_with_multiple_roles():
    #Arrange
    mock_session = MagicMock()
    mock_policy_document_by_role_and_policy_name = {
        "MockRole1": {
            "FakePolicy1": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "lambda:InvokeFunction",
                            "iam:PassRole"
                        ],
                        "Resource" : "*"
                    }
                ]
            }
        },
        "MockRole2": {
            "FakePolicy2": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "*"
                        ],
                        "Resource" : "*"
                    }
                ]
            }
        }
    }
    mock_role_name_one = "MockRole1"
    mock_role_name_two = "MockRole2"
    mock_role_names = [
        {"RoleName": mock_role_name_one},
        {"RoleName": mock_role_name_two},
    ]
    mock_policy_names = {
            mock_role_name_one: ["FakePolicy1"],
            mock_role_name_two: ["FakePolicy2"]
    }

    with (
        patch("aws_iam_security_auditor.audit_service.list_iam_roles") as mock_list_iam_roles,
        patch("aws_iam_security_auditor.audit_service.get_role_managed_policies") as mock_get_role_managed_policies,
        patch("aws_iam_security_auditor.audit_service.get_managed_policy_document") as mock_get_managed_policy_document,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_names") as mock_get_role_inline_policy_names,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_document") as mock_get_role_inline_policy_document,
    ):
        mock_list_iam_roles.return_value = mock_role_names
        mock_get_role_managed_policies.return_value = []
        mock_get_role_inline_policy_names.side_effect = (
            lambda session, role_name: mock_policy_names.get(role_name, [])
        )
        mock_get_role_inline_policy_document.side_effect = (
            lambda session, role_name, policy_name: mock_policy_document_by_role_and_policy_name.get(role_name, {}).get(policy_name)
        )
        expected_result = [
            SecurityFinding(rule_id='IAM-003', severity='REVIEW', role_name='MockRole1', policy_name='FakePolicy1', statement_number=1, description='Policy statement allows access to all resources.', action=None), 
            SecurityFinding(rule_id='IAM-004', severity='REVIEW', role_name='MockRole1', policy_name='FakePolicy1', statement_number=1, description='Can pass privileged IAM roles to AWS services', action='iam:PassRole'), 
            SecurityFinding(rule_id='IAM-001', severity='HIGH', role_name='MockRole2', policy_name='FakePolicy2', statement_number=1, description='Policy statement allows all actions on all resources.', action=None), 
            SecurityFinding(rule_id='IAM-003', severity='REVIEW', role_name='MockRole2', policy_name='FakePolicy2', statement_number=1, description='Policy statement allows access to all resources.', action=None)
        ]

        #Act
        result = audit_iam_roles(mock_session)

        #Assert
        mock_list_iam_roles.assert_called_once_with(mock_session)
        mock_get_role_managed_policies.assert_has_calls([
            call(mock_session, mock_role_name_one),
            call(mock_session, mock_role_name_two)
        ])
        mock_get_managed_policy_document.assert_not_called()
        mock_get_role_inline_policy_names.assert_has_calls([
            call(mock_session, mock_role_name_one),
            call(mock_session, mock_role_name_two)
        ])
        mock_get_role_inline_policy_document.assert_has_calls([
            call(mock_session, mock_role_name_one, mock_policy_names.get(mock_role_name_one)[0]),
            call(mock_session, mock_role_name_two, mock_policy_names.get(mock_role_name_two)[0])
        ])

        assert result == expected_result

def test_audit_iam_roles_with_no_policies():
    #Arrange
    mock_session = MagicMock()
    mock_role_name = "MockRole"
    mock_role_names = [
        {"RoleName": mock_role_name}
    ]

    with (
        patch("aws_iam_security_auditor.audit_service.list_iam_roles") as mock_list_iam_roles,
        patch("aws_iam_security_auditor.audit_service.get_role_managed_policies") as mock_get_role_managed_policies,
        patch("aws_iam_security_auditor.audit_service.get_managed_policy_document") as mock_get_managed_policy_document,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_names") as mock_get_role_inline_policy_names,
        patch("aws_iam_security_auditor.audit_service.get_role_inline_policy_document") as mock_get_role_inline_policy_document,
    ):
        mock_list_iam_roles.return_value = mock_role_names
        mock_get_role_managed_policies.return_value = []
        mock_get_role_inline_policy_names.return_value = []

        #Act
        result = audit_iam_roles(mock_session)

        #Assert
        mock_list_iam_roles.assert_called_once_with(mock_session)
        mock_get_role_managed_policies.assert_called_once_with(mock_session, mock_role_name)
        mock_get_role_inline_policy_names.assert_called_once_with(mock_session, mock_role_name)
        mock_get_managed_policy_document.assert_not_called()
        mock_get_role_inline_policy_document.assert_not_called()

        assert result == []

def test_auid_iam_roles_with_aws_api_exception():
    #Arrange
    mock_session = MagicMock()
    mock_error = ClientError(
        error_response={
            "Error": {
                "Code": "AccessDenied",
                "Message": "User is not authorized to perform iam:ListRoles"
            }
        },
        operation_name="ListRoles"
    )

    with patch("aws_iam_security_auditor.audit_service.list_iam_roles") as mock_list_iam_roles:
        mock_list_iam_roles.side_effect = mock_error
        with pytest.raises(ClientError) as exc_info:
            #Act
            audit_iam_roles(mock_session)

        #Assert
        assert exc_info.value.response["Error"]["Code"] == "AccessDenied"
