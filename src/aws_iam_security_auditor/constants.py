HIGH_RISK_IAM_ACTIONS = {
    "iam:passrole": "Can pass privileged IAM roles to AWS services",
    "iam:createaccesskey": "Can create long-lived IAM user credentials.",
    "iam:attacherolepolicy": "Can attach additional managed policies to roles.",
    "iam:putrolepolicy": "Can add or modify inline role permissions.",
    "iam:updateassumerolepolicy": "Can modify which principlas can assume a role.",
    "iam:createpolicyversion": "Can create new versions of managed policies.",
    "iam:setdefaultpolicyversion": "Can activate an existing managed policy version."
}
FULL_ADMIN_ACCESS_RISK_DESCRIPTION = "Policy statement allows all actions on all resources."
SERVICE_WILDCARD_RISK_DESCRIPTION = "Policy statement allows all actions for an AWS service."
BROAD_RESOURCE_RISK_DESCRIPTION = "Policy statement allows access to all resources."
WILD_CARD_PRINCIPLE_RISK_DESCRIPTION = "Wildcard principal permits sts:AssumeRole"
CROSS_ACCOUNT_TRUST_RISK_DESCRIPTION = (
    "Role trusts principal {principal} "
    "from external AWS account {account_id}"
)

IAM_001 = "IAM-001"
IAM_002 = "IAM-002"
IAM_003 = "IAM-003"
IAM_004 = "IAM-004"
IAM_005 = "IAM-005"
IAM_006 = "IAM-006"

HIGH = "HIGH"
REVIEW = "REVIEW"