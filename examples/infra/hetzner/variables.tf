variable "hcloud_token" {
  description = "Hetzner Cloud API token (or set HCLOUD_TOKEN env var)."
  type        = string
  sensitive   = true
  default     = null
}

variable "cluster_name" {
  description = "Short prefix for Hetzner resources and node hostnames."
  type        = string
  default     = "alakir"
}

variable "location" {
  description = "Hetzner Cloud location (hel1, fsn1, nbg1, ash, hil)."
  type        = string
  default     = "hel1"
}

variable "network_zone" {
  description = "Hetzner private network zone (eu-central for hel1/fsn1/nbg1, us-east for ash, us-west for hil)."
  type        = string
  default     = "eu-central"
}

variable "server_type" {
  description = "Hetzner Cloud server type (default cax31: 8 vCPU Ampere ARM64, 16 GB RAM; or cx42/cpx41 for x86_64)."
  type        = string
  default     = "cax31"
}

variable "ssh_public_key" {
  description = "SSH public key installed on root@ each NixOS node."
  type        = string
}

variable "admin_cidrs" {
  description = "CIDR blocks allowed to reach SSH (22) and the Alakir Control API/UI (7400)."
  type        = list(string)
  default     = ["0.0.0.0/0", "::/0"]
}

variable "alakir_flake" {
  description = "Nix flake reference supplying nixosModules.alakir."
  type        = string
  default     = "github:kinoko-sh/alakir/main"
}

variable "s3_region" {
  description = "Hetzner Object Storage region matching your location (hel1, fsn1, nbg1)."
  type        = string
  default     = "hel1"
}

variable "s3_endpoint" {
  description = "Optional override for S3 endpoint URL (defaults to https://<s3_region>.your-objectstorage.com)."
  type        = string
  default     = null
}

variable "s3_access_key" {
  description = "Hetzner Object Storage S3 access key (used by OpenTofu to create the bucket and written to /var/lib/alakir/s3.env mode 0600)."
  type        = string
  sensitive   = true
}

variable "s3_secret_key" {
  description = "Hetzner Object Storage S3 secret key (used by OpenTofu to create the bucket and written to /var/lib/alakir/s3.env mode 0600)."
  type        = string
  sensitive   = true
}

variable "force_destroy_bucket" {
  description = "Allow OpenTofu destroy to delete a non-empty Hetzner Object Storage bucket."
  type        = bool
  default     = true
}

variable "acme_email" {
  description = "Email address for automatic Let's Encrypt ACME HTTP-01 TLS certificates (null = self-signed certs)."
  type        = string
  default     = null
}

variable "acme_staging" {
  description = "Use Let's Encrypt staging directory when testing ACME."
  type        = bool
  default     = false
}

variable "redirect_https" {
  description = "Redirect HTTP ingress requests to HTTPS (except ACME HTTP-01 challenges)."
  type        = bool
  default     = false
}
