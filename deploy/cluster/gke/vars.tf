variable "name" {
  type        = string
  description = "The name of the GKE cluster"
}

variable "project_id" {
  type        = string
  description = "The GCP project ID"
}

variable "project_label" {
  type        = string
  description = "Project label that will be added to cluster, for personal use, set to your name"
}

variable "region" {
  type        = string
  description = "The GCP region to run in"
  default     = "us-west1"
}

variable "zone" {
  type        = string
  description = "The availability zone within the region"
  default     = "a"
}

variable "vpc_name" {
  type        = string
  description = "VPC name"
}

variable "subnet_name" {
  type        = string
  description = "subnet name"
  default     = "my-subnet"
}

variable "release_channel" {
  type        = string
  description = "GKE release channel (valid options are STABLE, REGULAR, RAPID, UNSPECIFIED)"
  default     = "STABLE"
}

variable "image_type" {
  type        = string
  description = "Node image type (valid options are COS_CONTAINERD, UBUNTU_CONTAINERD)"
  default     = "COS_CONTAINERD"
}

variable "machine_type" {
  type        = string
  description = "GCP VM machine type for nodes"
  default     = "n2-standard-2"
}

variable "num_nodes" {
  type        = number
  description = "Number of nodes in pool"
  default     = 2
}
