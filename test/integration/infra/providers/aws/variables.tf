variable "region" {
  type        = string
  description = "AWS region to be used."
  default     = "us-east-1"
}

variable "num_nodes" {
  type        = number
  description = "Number of nodes in each node pool"
  default     = 2
}

variable "instance_type" {
  type        = string
  description = "Instance type of nodes in node pools"
  default     = "t3a.medium"
}

variable "labels" {
  description = "A map of labels to apply to contained resources."
  default     = {}
  type        = map(string)
}

variable "registry_password" {
  type = string
  description = "Registry password, usually gcr_sa key json"
}
