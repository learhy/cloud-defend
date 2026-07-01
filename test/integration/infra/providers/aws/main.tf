provider "aws" {
  region = local.region
}

locals {
  region = var.region

  metadata = merge(var.labels, {
    managed_by  = "terraform"
    division    = "engineering"
    org         = "security"
    team        = "integrations"
    project     = "cloud-defend-ci"
  })
}

###
# EKS 1.27
###
module "eks_1_27" {
  source                    = "./modules/aws_eks"
  name_prefix               = "cloud_defend_ci"
  eks_version               = "1.27"
  num_nodes                 = var.num_nodes
  instance_type             = var.instance_type
  labels                    = local.metadata
  manage_aws_auth_configmap = false
}

provider "kubernetes" {
  alias                  = "k8s_1_27"
  host                   = module.eks_1_27.cluster_endpoint
  cluster_ca_certificate = base64decode(module.eks_1_27.cluster_certificate_authority_data)

  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    # This requires the awscli to be installed locally where Terraform is executed.
    args = ["eks", "get-token", "--cluster-name", module.eks_1_27.cluster_name]
  }
}

module "eks_1_27_k8s_resources" {
  source = "../../modules/k8s_resources"

  create_gcr_secret = true
  registry_password = var.registry_password

  providers = {
    kubernetes = kubernetes.k8s_1_27
  }
}

###
# EKS 1.26
###
module "eks_1_26" {
  source                    = "./modules/aws_eks"
  name_prefix               = "cloud_defend_ci"
  eks_version               = "1.26"
  num_nodes                 = var.num_nodes
  instance_type             = var.instance_type
  labels                    = local.metadata
  manage_aws_auth_configmap = false

}

provider "kubernetes" {
  alias                  = "k8s_1_26"
  host                   = module.eks_1_26.cluster_endpoint
  cluster_ca_certificate = base64decode(module.eks_1_26.cluster_certificate_authority_data)

  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    # This requires the awscli to be installed locally where Terraform is executed.
    args = ["eks", "get-token", "--cluster-name", module.eks_1_26.cluster_name]
  }
}

module "eks_1_26_k8s_resources" {
  source = "../../modules/k8s_resources"

  create_gcr_secret = true
  registry_password = var.registry_password

  providers = {
    kubernetes = kubernetes.k8s_1_26
  }
}


###
# EKS 1.25
###
module "eks_1_25" {
  source                    = "./modules/aws_eks"
  name_prefix               = "cloud_defend_ci"
  eks_version               = "1.25"
  num_nodes                 = var.num_nodes
  instance_type             = var.instance_type
  labels                    = local.metadata
  manage_aws_auth_configmap = false
}

provider "kubernetes" {
  alias                  = "k8s_1_25"
  host                   = module.eks_1_25.cluster_endpoint
  cluster_ca_certificate = base64decode(module.eks_1_25.cluster_certificate_authority_data)

  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    # This requires the awscli to be installed locally where Terraform is executed.
    args = ["eks", "get-token", "--cluster-name", module.eks_1_25.cluster_name]
  }
}

module "eks_1_25_k8s_resources" {
  source = "../../modules/k8s_resources"

  create_gcr_secret = true
  registry_password = var.registry_password

  providers = {
    kubernetes = kubernetes.k8s_1_25
  }
}

