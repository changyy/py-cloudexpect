"""Condition keys known to exist, for services this lint claims to cover.

A key of a covered service that is not listed here is reported as FAIL (the console would refuse the
policy, e.g. the non-existent `ec2:DryRun`). Keys of other services only get a WARN. If AWS adds a key
before this list does, add it under `[lint] known_condition_keys` in your expectation file or pass
`--known-key`. Matching is case-insensitive; a trailing `/*` stands for any tag key.
The authoritative check is IAM Access Analyzer `ValidatePolicy`; this list is the offline approximation.
"""

COVERED_SERVICES = {"aws", "ec2", "iam", "sts", "ssm", "s3", "route53"}

KNOWN_KEYS = {
    # global
    "aws:CalledVia", "aws:CalledViaFirst", "aws:CalledViaLast", "aws:CurrentTime", "aws:EpochTime",
    "aws:Ec2InstanceSourcePrivateIPv4", "aws:Ec2InstanceSourceVpc", "aws:FederatedProvider",
    "aws:MultiFactorAuthAge", "aws:MultiFactorAuthPresent", "aws:PrincipalAccount", "aws:PrincipalArn",
    "aws:PrincipalIsAWSService", "aws:PrincipalOrgID", "aws:PrincipalOrgPaths", "aws:PrincipalServiceName",
    "aws:PrincipalServiceNamesList", "aws:PrincipalTag/*", "aws:PrincipalType", "aws:Referer",
    "aws:RequestedRegion", "aws:RequestTag/*", "aws:ResourceAccount", "aws:ResourceOrgID",
    "aws:ResourceOrgPaths", "aws:ResourceTag/*", "aws:SecureTransport", "aws:SourceAccount", "aws:SourceArn",
    "aws:SourceIdentity", "aws:SourceIp", "aws:SourceOrgID", "aws:SourceOrgPaths", "aws:SourceVpc",
    "aws:SourceVpce", "aws:TagKeys", "aws:TokenIssueTime", "aws:UserAgent", "aws:userid", "aws:username",
    "aws:ViaAWSService", "aws:VpcSourceIp",
    # ec2
    "ec2:AccepterVpc", "ec2:Attribute/*", "ec2:AuthorizedService", "ec2:AuthorizedUser",
    "ec2:AvailabilityZone", "ec2:CreateAction", "ec2:EbsOptimized", "ec2:Encrypted", "ec2:ImageID",
    "ec2:ImageType", "ec2:InstanceID", "ec2:InstanceMarketType", "ec2:InstanceMetadataTags",
    "ec2:InstanceProfile", "ec2:InstanceType", "ec2:IsLaunchTemplateResource", "ec2:KeyPairName",
    "ec2:KeyPairType", "ec2:LaunchTemplate", "ec2:ManagedResourceOperator", "ec2:MetadataHttpEndpoint",
    "ec2:MetadataHttpPutResponseHopLimit", "ec2:MetadataHttpTokens", "ec2:NewInstanceProfile", "ec2:Owner",
    "ec2:ParentSnapshot", "ec2:ParentVolume", "ec2:Permission", "ec2:PlacementGroup", "ec2:ProductCode",
    "ec2:Public", "ec2:Region", "ec2:RequesterVpc", "ec2:ResourceTag/*", "ec2:RoleDelivery",
    "ec2:RootDeviceType", "ec2:SnapshotTime", "ec2:SourceInstanceARN", "ec2:Subnet", "ec2:SubnetID",
    "ec2:Tenancy", "ec2:VolumeIops", "ec2:VolumeSize", "ec2:VolumeThroughput", "ec2:VolumeType", "ec2:Vpc",
    "ec2:VpceServiceName",
    # iam
    "iam:AssociatedResourceArn", "iam:AWSServiceName", "iam:OrganizationsPolicyId", "iam:PassedToService",
    "iam:PermissionsBoundary", "iam:PolicyARN", "iam:ResourceTag/*",
    # sts
    "sts:DurationSeconds", "sts:ExternalId", "sts:RoleSessionName", "sts:SourceIdentity",
    "sts:TransitiveTagKeys",
    # ssm
    "ssm:AutoApprove", "ssm:DocumentCategories", "ssm:Overwrite", "ssm:Policies", "ssm:Recursive",
    "ssm:resourceTag/*", "ssm:SessionDocumentAccessCheck", "ssm:SyncType",
    # s3
    "s3:authType", "s3:delimiter", "s3:ExistingObjectTag/*", "s3:max-keys", "s3:object-lock-mode",
    "s3:object-lock-remaining-retention-days", "s3:prefix", "s3:RequestObjectTag/*",
    "s3:RequestObjectTagKeys", "s3:ResourceAccount", "s3:signatureversion", "s3:TlsVersion", "s3:VersionId",
    "s3:x-amz-acl", "s3:x-amz-content-sha256", "s3:x-amz-copy-source", "s3:x-amz-metadata-directive",
    "s3:x-amz-server-side-encryption", "s3:x-amz-server-side-encryption-aws-kms-key-id",
    # route53
    "route53:ChangeResourceRecordSetsActions", "route53:ChangeResourceRecordSetsNormalizedRecordNames",
    "route53:ChangeResourceRecordSetsRecordTypes", "route53:VPCs",
}


def is_known(key: str, extra: list[str] | None = None) -> bool:
    k = key.lower()
    for known in list(KNOWN_KEYS) + list(extra or []):
        kn = known.lower()
        if kn.endswith("/*") and k.startswith(kn[:-1]) and len(k) > len(kn) - 1:
            return True
        if k == kn:
            return True
    return False


def service_of(key: str) -> str:
    return key.split(":", 1)[0].lower() if ":" in key else ""
