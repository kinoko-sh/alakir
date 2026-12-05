output "node_public_ips" {
  description = "Public IPv4 addresses of the 3 Hetzner Cloud Alakir nodes (point your DNS A records here)."
  value       = { for k, v in hcloud_server.node : k => v.ipv4_address }
}

output "node_private_ips" {
  description = "Private Hetzner Cloud Network IPv4 addresses used for Raft mTLS and WireGuard endpoints."
  value       = { for k, v in local.nodes : k => v.private_ip }
}

output "nix_system" {
  description = "Nix system architecture selected for this server_type."
  value       = local.nix_system
}

output "api_url" {
  description = "Alakir Control API + embedded SQL/cluster UI on node-1."
  value       = "http://${hcloud_server.node["node-1"].ipv4_address}:7400"
}

output "ui_url" {
  description = "Alakir Web UI on node-1."
  value       = "http://${hcloud_server.node["node-1"].ipv4_address}:7400/ui"
}

output "api_token" {
  description = "Cluster Control API bearer token."
  value       = random_id.api_token.hex
  sensitive   = true
}

output "s3_bucket" {
  description = "Hetzner Object Storage bucket name created by OpenTofu."
  value       = aws_s3_bucket.alakir.bucket
}

output "s3_endpoint" {
  description = "Hetzner Object Storage S3 endpoint URL."
  value       = local.s3_endpoint
}

output "neon_s3_uri_prefix" {
  description = "Pass --archive <this>/<db-name> --archive-endpoint <s3_endpoint> --archive-region <s3_region> when creating a Mini-Neon database."
  value       = "s3://${aws_s3_bucket.alakir.bucket}"
}

output "ssh_commands" {
  description = "Quick SSH commands for each cluster node."
  value       = { for k, v in hcloud_server.node : k => "ssh root@${v.ipv4_address}" }
}
