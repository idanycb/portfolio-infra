output "cluster_id" {
  description = "OCID of the OKE cluster."
  value       = oci_containerengine_cluster.this.id
}

output "private_endpoint" {
  description = "Private Kubernetes API endpoint as ip:6443, reachable through an `infra tunnel` Bastion session."
  value       = oci_containerengine_cluster.this.endpoints[0].private_endpoint
}
