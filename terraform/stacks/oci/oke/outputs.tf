output "cluster_id" {
  description = "OCID of the OKE cluster."
  value       = oci_containerengine_cluster.this.id
}

output "kubernetes_version" {
  description = "Kubernetes version of the control plane and node pool."
  value       = oci_containerengine_cluster.this.kubernetes_version
}

output "private_endpoint" {
  description = "Private Kubernetes API endpoint as ip:6443, reachable through an `infra tunnel` Bastion session."
  value       = oci_containerengine_cluster.this.endpoints[0].private_endpoint
}
