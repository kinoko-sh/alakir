terraform {
  required_version = ">= 1.6.0"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.49"
    }
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

provider "hcloud" {
  token = var.hcloud_token
}

# Hetzner Object Storage is S3-compatible; manage the bucket declaratively via the S3 provider.
provider "aws" {
  region                      = var.s3_region
  access_key                  = var.s3_access_key
  secret_key                  = var.s3_secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  s3_use_path_style           = true

  endpoints {
    s3 = local.s3_endpoint
  }
}

locals {
  is_arm      = startswith(lower(var.server_type), "cax")
  nix_system  = local.is_arm ? "aarch64-linux" : "x86_64-linux"
  s3_endpoint = coalesce(var.s3_endpoint, "https://${var.s3_region}.your-objectstorage.com")

  nodes = {
    "node-1" = { private_ip = "10.20.1.10", is_bootstrap = true, join_delay = 0 }
    "node-2" = { private_ip = "10.20.1.11", is_bootstrap = false, join_delay = 0 }
    "node-3" = { private_ip = "10.20.1.12", is_bootstrap = false, join_delay = 5 }
  }

  bootstrap_ip = local.nodes["node-1"].private_ip
}

# --- Private Network (10.20.0.0/16) + Public Firewall ---

resource "hcloud_network" "main" {
  name     = "${var.cluster_name}-net"
  ip_range = "10.20.0.0/16"
}

resource "hcloud_network_subnet" "main" {
  network_id   = hcloud_network.main.id
  type         = "cloud"
  network_zone = var.network_zone
  ip_range     = "10.20.1.0/24"
}

resource "hcloud_firewall" "cluster" {
  name = "${var.cluster_name}-fw"

  # Public HTTP/HTTPS edge ingress (plus Let's Encrypt ACME HTTP-01)
  rule {
    description = "HTTP ingress"
    direction   = "in"
    protocol    = "tcp"
    port        = "80"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    description = "HTTPS ingress"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  # Admin SSH and Control API / UI (bearer-token authenticated)
  rule {
    description = "SSH"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "Alakir Control API and UI"
    direction   = "in"
    protocol    = "tcp"
    port        = "7400"
    source_ips  = var.admin_cidrs
  }
}

resource "hcloud_placement_group" "cluster" {
  name = "${var.cluster_name}-spread"
  type = "spread"
}

resource "hcloud_ssh_key" "admin" {
  name       = "${var.cluster_name}-admin"
  public_key = var.ssh_public_key
}

# --- Hetzner Object Storage Bucket + Cluster Bootstrap Tokens ---

resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "alakir" {
  bucket        = "${var.cluster_name}-${var.s3_region}-${random_id.bucket_suffix.hex}"
  force_destroy = var.force_destroy_bucket
}

resource "random_id" "join_token" {
  byte_length = 32
}

resource "random_id" "api_token" {
  byte_length = 32
}

# --- 3x Hetzner Cloud VMs (installed cleanly with NixOS via nixos-anywhere + disko) ---

resource "hcloud_server" "node" {
  for_each = local.nodes

  name               = "${var.cluster_name}-${each.key}"
  location           = var.location
  server_type        = var.server_type
  image              = "ubuntu-24.04"
  placement_group_id = hcloud_placement_group.cluster.id
  firewall_ids       = [hcloud_firewall.cluster.id]
  ssh_keys           = [hcloud_ssh_key.admin.id]

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  network {
    network_id = hcloud_network.main.id
    ip         = each.value.private_ip
  }

  depends_on = [hcloud_network_subnet.main]

  lifecycle {
    ignore_changes = [ssh_keys, image]
  }

  labels = {
    cluster = var.cluster_name
    role    = "voter"
  }
}

# --- Generated NixOS + Disko Flake & Per-Node Secret Extra-Files (gitignored) ---

resource "local_file" "nixos_flake" {
  filename = "${path.module}/.generated/nixos/flake.nix"
  content = templatefile("${path.module}/templates/flake.nix.tftpl", {
    alakir_flake = var.alakir_flake
    nix_system   = local.nix_system
  })
}

resource "local_file" "disko_config" {
  filename = "${path.module}/.generated/nixos/disko-config.nix"
  content = templatefile("${path.module}/templates/disko-config.nix.tftpl", {
    is_arm = local.is_arm
  })
}

resource "local_file" "node_nix" {
  for_each = local.nodes

  filename = "${path.module}/.generated/nixos/${each.key}.nix"
  content = templatefile("${path.module}/templates/node.nix.tftpl", {
    node_name      = "${var.cluster_name}-${each.key}"
    is_arm         = local.is_arm
    ssh_public_key = var.ssh_public_key
    private_ip     = each.value.private_ip
    bootstrap_ip   = local.bootstrap_ip
    is_bootstrap   = each.value.is_bootstrap
    join_delay     = each.value.join_delay
    acme_email     = var.acme_email
    acme_staging   = var.acme_staging
    redirect_https = var.redirect_https
    s3_bucket      = aws_s3_bucket.alakir.bucket
    s3_region      = var.s3_region
    s3_endpoint    = local.s3_endpoint
  })
}

resource "local_sensitive_file" "s3_env" {
  filename        = "${path.module}/.generated/extra/var/lib/alakir/s3.env"
  file_permission = "0600"
  content         = <<-EOT
    AWS_ACCESS_KEY_ID=${var.s3_access_key}
    AWS_SECRET_ACCESS_KEY=${var.s3_secret_key}
  EOT
}

resource "local_sensitive_file" "bootstrap_env" {
  filename        = "${path.module}/.generated/extra/var/lib/alakir/bootstrap.env"
  file_permission = "0600"
  content         = <<-EOT
    ALAKIR_JOIN_TOKEN=${random_id.join_token.hex}
    ALAKIR_API_TOKEN=${random_id.api_token.hex}
  EOT
}
