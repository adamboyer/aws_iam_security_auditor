from aws_iam_security_auditor.models import SecurityFinding
from aws_iam_security_auditor.aws_client import list_iam_roles, get_role_managed_policies, get_managed_policy_document, get_role_inline_policy_names, get_role_inline_policy_document
from aws_iam_security_auditor.reporting import analyze_policy
from aws_iam_security_auditor.audit_service import audit_iam_roles
from unittest.mock import MagicMock, patch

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

        #Act
        result = audit_iam_roles(mock_session)

        #Assert
        mock_list_iam_roles.assert_called_once_with(mock_session)
        mock_get_role_managed_policies.assert_called_once_with(mock_session, mock_role_name)
        mock_get_managed_policy_document.assert_called_once_with(mock_session, mock_managed_policies[0].get("PolicyArn"))
        mock_get_role_inline_policy_names.assert_called_once_with(mock_session, mock_role_name)
        mock_get_role_inline_policy_document.assert_not_called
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
        assert result == expected_result 


