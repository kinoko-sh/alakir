terraform {
  required_version = ">= 1.6.0"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.50"
    }
  }
}

# Reads HCLOUD_TOKEN from the environment (never store API tokens in .tf or .tfvars).
provider "hcloud" {}
