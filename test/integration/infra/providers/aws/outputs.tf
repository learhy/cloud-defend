###
# EKS 1.27
###
output "eks_1_27_ca_certificate" {
  value     = base64encode(module.eks_1_27.cluster_certificate_authority_data)
  sensitive = true
}

output "eks_1_27_cluster_endpoint" {
  value     = module.eks_1_27.cluster_endpoint
  sensitive = true
}

###
# EKS 1.26
###
output "eks_1_26_ca_certificate" {
  value     = base64encode(module.eks_1_26.cluster_certificate_authority_data)
  sensitive = true
}

output "eks_1_26_cluster_endpoint" {
  value     = module.eks_1_26.cluster_endpoint
  sensitive = true
}

###
# EKS 1.25
###
output "eks_1_25_ca_certificate" {
  value     = base64encode(module.eks_1_25.cluster_certificate_authority_data)
  sensitive = true
}

output "eks_1_25_cluster_endpoint" {
  value     = module.eks_1_25.cluster_endpoint
  sensitive = true
}
