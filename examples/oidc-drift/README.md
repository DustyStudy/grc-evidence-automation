# OIDC drift: finding to Terraform PR to signed evidence

A sandbox test of `grc-evidence tickets` against a real account. A GitHub OIDC role trust is widened by hand (drift). The collector records it in a KMS-signed run, `tickets` raises one ticket for the role's owner, a Terraform PR fixes the trust, and a later signed run shows the ticket resolved. Each step is rules only: no model is called.

What it creates: one IAM role, `grc-oidc-canary`, with no permissions, that trusts the account's existing GitHub Actions OIDC provider, and one asymmetric KMS key that signs the runs. The second role, `grc-oidc-canary-unowned`, is created by hand (step 3) outside Terraform and isn't in [owners.yaml](owners.yaml), as a role with no known owner. Expect about $1 a month for the key until it is deleted. Nothing here creates the OIDC provider.

## Steps

Run from this directory, with credentials for a sandbox account. Print the partition, account and region before each plan or change:

```bash
aws sts get-caller-identity --query Arn --output text   # arn:<partition>:sts::<account>:...
```

1. **Deploy.** `terraform -chdir=terraform init`, then `terraform -chdir=terraform plan -out=tfplan`, read the plan, and `terraform -chdir=terraform apply tfplan`. Copy `config.example.yaml` to `config.yaml` and set `kms_key_id` to the `signing_key_arn` output.
2. **Baseline.** `grc-evidence collect --config config.yaml`, then `grc-evidence tickets ./runs --key-id <signing_key_arn> --owners owners.yaml --ledger tickets.json`. Expect no ticket events.
3. **Drift.** Copy `drift-trust.example.json` to `drift-trust.json` and set the provider ARN to your partition and account (the `partition` and `account_id` outputs). Widen the canary with `aws iam update-assume-role-policy --role-name grc-oidc-canary --policy-document file://drift-trust.json`, and create the unowned role by hand with the same trust: `aws iam create-role --role-name grc-oidc-canary-unowned --assume-role-policy-document file://drift-trust.json`. Both now trust `repo:<owner>/*`.
4. **Finding.** Collect and run `tickets` again. Expect two `NEW` events: `grc-oidc-canary` with `action=terraform_pr` and its owner, `grc-oidc-canary-unowned` with `owner=UNKNOWN action=triage`.
5. **Duplicate.** Collect and run `tickets` once more. Expect two `DUPLICATE` events and no new ticket.
6. **Terraform PR.** Open a PR that changes `owned_role_subjects` in [terraform/main.tf](terraform/main.tf): name the extra repository that needed access as an exact subject rather than a wildcard. Cite the ticket's fingerprint and the run IDs. After merge, plan and apply from the merged commit. The apply puts the trust back to `StringEquals`.
7. **Closure.** Collect and run `tickets`. Expect `RESOLVED` for `grc-oidc-canary` and `DUPLICATE` for the unowned role, which stays open for triage.
8. **Failed verification.** Copy `runs` to another directory, change one character in an evidence file of the latest run, and run `tickets` on the copy with a copy of the ledger. Expect exit code 1, `TAMPERED/INCONSISTENT`, no tickets, and an unchanged ledger. `grc-evidence verify ./runs --key-id <signing_key_arn>` still passes on the original.

## Teardown

First save the output of `grc-evidence verify ./runs --key-id <signing_key_arn>`: once the key is scheduled for deletion, KMS refuses to verify with it, so the runs can't be verified after the destroy.

```bash
aws iam delete-role --role-name grc-oidc-canary-unowned
terraform -chdir=terraform plan -destroy -out=destroy.tfplan
terraform -chdir=terraform apply destroy.tfplan
```

The key goes into a 7-day deletion window, and can be restored with `aws kms cancel-key-deletion` during it if the runs must be verified again.
