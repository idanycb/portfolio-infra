output "hostnames" {
  description = "Public hostnames, and whether Cloudflare Access protects them."
  value       = { for label in keys(var.apps) : "${label}.${local.zone_name}" => contains(keys(local.private), label) }
}
