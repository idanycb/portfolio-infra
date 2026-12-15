output "instance_id" {
  description = "OCID of the Tailscale subnet router VM."
  value       = oci_core_instance.router.id
}

output "tailscale_hostname" {
  description = "Hostname the router registers with on the tailnet."
  value       = local.hostname
}

output "router_tag" {
  description = "Tailscale tag on the router; the ACL and auth key use it."
  value       = local.router_tag
}
