output "ca_certificate" {
  value = module.gke.ca_certificate
}

output "cluster_endpoint" {
  value = module.gke.cluster_endpoint
}
