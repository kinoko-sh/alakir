variable "cluster_name" {
  description = "Prefix for Hetzner Cloud resources (servers, firewall, placement group, primary IPs)."
  type        = string
  default     = "alakir"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,30}$", var.cluster_name))
    error_message = "cluster_name must be lowercase alphanumeric + hyphens (1..31 chars, starting with a letter)."
  }
}

variable "cluster_size" {
  description = "Number of AlakirOS nodes (1 for single-node, 3 for HA mTLS Raft cluster)."
  type        = number
  default     = 3

  validation {
    condition     = contains([1, 3], var.cluster_size)
    error_message = "AlakirOS supports cluster_size = 1 or cluster_size = 3."
  }
}

variable "location" {
  description = "Hetzner Cloud location (fsn1, nbg1, or hel1 recommended for CAX ARM64 + HOS)."
  type        = string
  default     = "fsn1"

  validation {
    condition     = contains(["fsn1", "nbg1", "hel1", "ash", "hil", "sin"], var.location)
    error_message = "Unsupported Hetzner Cloud location."
  }
}

variable "server_type" {
  description = "Hetzner Cloud ARM64 server type (cax11, cax21, cax31, cax41)."
  type        = string
  default     = "cax21"

  validation {
    condition     = startswith(var.server_type, "cax")
    error_message = "AlakirOS targets AArch64; server_type must be an ARM64 CAX type (e.g. cax21)."
  }
}

variable "peer_port" {
  description = "Raft mTLS peer-to-peer mesh TCP port."
  type        = number
  default     = 9000

  validation {
    condition     = var.peer_port >= 1 && var.peer_port <= 65535 && !contains([22, 80, 443, 5432, 8080, 8443], var.peer_port)
    error_message = "peer_port must be 1..65535 and must not collide with 22, 80, 443, 5432, 8080, or 8443."
  }
}

variable "ssh_public_key_path" {
  description = "Path to your local SSH public key registered in Hetzner Cloud for passwordless Rescue flashing."
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "admin_cidrs" {
  description = "CIDR list allowed to reach :8443 (mTLS admin), :8080 (HTTP status/Raft), :5432 (Mini-Neon PG), :22 (Rescue SSH), and ICMP. Must NOT be 0.0.0.0/0 unless allow_open_admin = true."
  type        = list(string)

  validation {
    condition     = length(var.admin_cidrs) > 0
    error_message = "admin_cidrs must contain at least one CIDR (e.g. [\"<your-ip>/32\"])."
  }
}

variable "allow_open_admin" {
  description = "Explicit opt-in to allow 0.0.0.0/0 in admin_cidrs (NOT recommended for production)."
  type        = bool
  default     = false
}

variable "public_ingress" {
  description = "Allow public 0.0.0.0/0 access to :80 (HTTP redirect/ACME) and :443 (HTTPS edge ingress)."
  type        = bool
  default     = true
}

variable "primary_ip_auto_delete" {
  description = "Delete primary IPs when servers/stack are destroyed (true avoids orphaned billed IPs; set false to retain IPs permanently)."
  type        = bool
  default     = true
}

variable "enable_ipv6" {
  description = "Keep IPv6 enabled on server public_net (set true when importing Hetzner servers created with default IPv6)."
  type        = bool
  default     = false
}
