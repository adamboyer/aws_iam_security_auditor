from aws_iam_security_auditor.reporting import *
from aws_iam_security_auditor.models import SecurityFinding

def test_build_high_risk_iam_findings():
    #Arrange
    mock_role_name = "PaymentProcessingRole"
    mock_policy_name = "CustomPaymentPolicy"
    mock_matches = [
        (1, "iam:PassRole"),
        (2, "iam:CreateAccessKey")
    ]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name="PaymentProcessingRole",
            policy_name="CustomPaymentPolicy",
            statement_number=1,
            description="Can pass privileged IAM roles to AWS services",
            action="iam:PassRole"
        ),
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name="PaymentProcessingRole",
            policy_name="CustomPaymentPolicy",
            statement_number=2,
            description="Can create long-lived IAM user credentials.",
            action="iam:CreateAccessKey"
        ),
    ]

    #Act
    result = build_high_risk_iam_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result