output "cluster_ips" {
  description = "Comma-separated cluster IPv4s ready for deploy-hetzner-cluster.sh --ips"
  value       = join(",", [for ip in hcloud_primary_ip.node : ip.ip_address])
}

output "node_ips" {
  description = "Ordered list of cluster node IPv4 addresses (node-1 .. node-N)"
  value       = [for ip in hcloud_primary_ip.node : ip.ip_address]
}

output "node_ids" {
  description = "Ordered list of Hetzner Cloud server IDs (node-1 .. node-N)"
  value       = [for s in hcloud_server.node : s.id]
}

output "ssh_key_id" {
  description = "Hetzner Cloud SSH key ID used by --auto-rescue"
  value       = hcloud_ssh_key.deploy.id
}

output "ssh_private_key_path" {
  description = "Local SSH private key path matching hcloud_ssh_key.deploy"
  value       = pathexpand(trimsuffix(var.ssh_public_key_path, ".pub"))
}

output "firewall_id" {
  description = "Hetzner Cloud Firewall ID attached to all cluster nodes"
  value       = hcloud_firewall.cluster.id
}

output "deploy_command" {
  description = "One-command build + auto-rescue + parallel flash + quorum verify (+ HOS S3 via --s3-env)"
  value       = "./os/scripts/deploy-hetzner-cluster.sh --tofu-dir os/infra/hetzner --auto-rescue --s3-env"
}
