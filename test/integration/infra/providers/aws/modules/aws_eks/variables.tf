variable "eks_cluster_role" {
  type = string
  description = "IAM role that provides permissions for the Kubernetes control plane to make calls to AWS API operations on your behalf."
  default     = "arn:aws:iam::144492464627:role/ElasticSEIEKSCluster"
}

variable "eks_node_group_role" {
  type = string
  description = "IAM Role that provides permissions for the EKS Node Group."
  default     = "arn:aws:iam::144492464627:role/ElasticSEIEKSWorkerNode"
}

variable "labels" {
  type        = map(string)
  description = "A map of labels to apply to contained resources."
  default     = {}
}

variable "name_prefix" {
  type = string
  description = "Prefix that will be used when generating cluster name"
  default = "eks"
}

variable "eks_version" {
  type = string
  description = "EKS version for cluster"
}

variable "num_nodes" {
  type = number
  description = "Number of nodes in each node pool"
  default = 2
}

variable "instance_type" {
  type = string
  description = "Instance type of nodes in node pools"
  default = "t3a.medium"
}

variable "cidr_prefix" {
  type = string
  description = "First two octets of the IP range used for EKS node VPC."
  default     = "10.50"
}

variable "manage_aws_auth_configmap" {
  type        = bool
  description = "Determines whether to manage the aws-auth configmap"
  default     = false
}

variable "map_users" {
  type = list(object({
    userarn  = string
    username = string
    groups   = list(string)
  }))
  description = "Additional IAM users to add to the aws-auth configmap. See https://docs.aws.amazon.com/eks/latest/userguide/add-user-role.html."
  default = []
}
