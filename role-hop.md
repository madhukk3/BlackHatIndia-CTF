# Role Hop — Conceptual Write-up

- **Event:** Black Hat India CTF
- **Category:** Cloud Security (AWS IAM / STS / S3)

## Underlying Mechanism
The environment exposes a multi-hop IAM privilege escalation path caused by overly permissive trust policies. A low-privilege CI identity can assume an intermediate build role because its trust policy trusts the account root rather than a specific principal, and that intermediate role can in turn assume a privileged break-glass role whose required `ExternalId` is discoverable from role metadata.

## Defensive Mitigations
- Restrict IAM role trust policies to explicit, least-privilege principal ARNs rather than the entire AWS account root.
- Treat `ExternalId` values as sensitive, avoid storing them in publicly readable or broadly listable IAM metadata/tags, and enforce strict `sts:AssumeRole` conditions.
