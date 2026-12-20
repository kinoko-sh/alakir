locals {
  node_peer_cidrs = [for ip in hcloud_primary_ip.node : "${ip.ip_address}/32"]
}

resource "hcloud_ssh_key" "deploy" {
  name       = "${var.cluster_name}-deploy"
  public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
  labels = {
    managed_by = "opentofu"
    cluster    = var.cluster_name
  }
}

resource "hcloud_placement_group" "cluster" {
  count = var.cluster_size == 3 ? 1 : 0
  name  = "${var.cluster_name}-spread"
  type  = "spread"
  labels = {
    managed_by = "opentofu"
    cluster    = var.cluster_name
  }
}

resource "hcloud_primary_ip" "node" {
  count       = var.cluster_size
  name        = "${var.cluster_name}-ip-${count.index + 1}"
  type        = "ipv4"
  location    = var.location
  auto_delete = var.primary_ip_auto_delete
  labels = {
    managed_by = "opentofu"
    cluster    = var.cluster_name
    node_id    = tostring(count.index + 1)
  }

  lifecycle {
    ignore_changes = [assignee_id, assignee_type]
  }
}

resource "hcloud_firewall" "cluster" {
  name = "${var.cluster_name}-fw"
  labels = {
    managed_by = "opentofu"
    cluster    = var.cluster_name
  }

  lifecycle {
    precondition {
      condition     = var.allow_open_admin || !contains(var.admin_cidrs, "0.0.0.0/0")
      error_message = "Refusing to expose admin/PG/SSH ports to 0.0.0.0/0; pass your /32 IP in admin_cidrs (or set allow_open_admin = true)."
    }
  }

  dynamic "rule" {
    for_each = var.public_ingress ? [80, 443] : []
    content {
      description = "Public AlakirOS edge ingress :${rule.value}"
      direction   = "in"
      protocol    = "tcp"
      port        = tostring(rule.value)
      source_ips  = ["0.0.0.0/0"]
    }
  }

  dynamic "rule" {
    for_each = var.cluster_size == 3 ? [1] : []
    content {
      description = "AlakirOS Ring-3 TLS 1.3 mTLS Raft peer mesh (cluster nodes only)"
      direction   = "in"
      protocol    = "tcp"
      port        = tostring(var.peer_port)
      source_ips  = local.node_peer_cidrs
    }
  }

  rule {
    description = "AlakirOS Ring-3 TLS 1.3 mTLS admin control plane :8443"
    direction   = "in"
    protocol    = "tcp"
    port        = "8443"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "AlakirOS HTTP status / Raft API :8080"
    direction   = "in"
    protocol    = "tcp"
    port        = "8080"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "AlakirOS Mini-Neon PostgreSQL wire protocol :5432"
    direction   = "in"
    protocol    = "tcp"
    port        = "5432"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "Hetzner Rescue System SSH :22 (used only during flashing; AlakirOS runs no SSH daemon)"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "ICMP diagnostics from admin CIDRs"
    direction   = "in"
    protocol    = "icmp"
    source_ips  = var.admin_cidrs
  }
}

resource "hcloud_server" "node" {
  count              = var.cluster_size
  name               = "${var.cluster_name}-node-${count.index + 1}"
  server_type        = var.server_type
  location           = var.location
  image              = "ubuntu-24.04"
  placement_group_id = var.cluster_size == 3 ? hcloud_placement_group.cluster[0].id : null
  ssh_keys           = [hcloud_ssh_key.deploy.id]
  firewall_ids       = [hcloud_firewall.cluster.id]

  public_net {
    ipv4_enabled = true
    ipv4         = hcloud_primary_ip.node[count.index].id
    ipv6_enabled = var.enable_ipv6
  }

  labels = {
    managed_by = "opentofu"
    cluster    = var.cluster_name
    role       = "alakir-os-node"
    node_id    = tostring(count.index + 1)
  }

  lifecycle {
    # After initial creation, disks are flashed directly to native zero-Linux AlakirOS.
    ignore_changes = [image, ssh_keys, public_net]
  }
}
