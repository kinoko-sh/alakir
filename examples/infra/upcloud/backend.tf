# Remote S3 state backend (configured via gitignored `backend.hcl` or `-backend-config` flags).
# See README.md for migrating local state into UpCloud Managed Object Storage.
terraform {
  backend "s3" {}
}
