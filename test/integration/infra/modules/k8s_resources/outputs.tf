output "cluster_sa_token" {
  value = kubernetes_secret_v1.sa_secret.binary_data
  sensitive = true
}
