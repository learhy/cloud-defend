variable "name" {
  type = string
  description = "Cluster name"
}

variable "region" {
  type = string
  description = "GCP region"
}

variable "zone" {
  type = string
  description = "The zone within the region"
}

variable "release_channel" {
  type = string
  description = "The GKE release channel"
  default = "UNSPECIFIED"
}

variable "network" {
  type = string
  description = "VPC network name"
}

variable "subnet" {
  type = string
  description = "VPC subnet name"
}

variable "machine_type" {
  type = string
  description = "GCP VM machine type for nodes"
  default = "e2-standard-2"
}

variable "image_type" {
  type = string
  description = "image type for node pool"
}

variable "num_nodes" {
  type = number
  description = "Number of nodes in pool"
  default = 2
}

variable "project_label" {
  type = string
  description = "value that will be added to the project label on cluster (not GCP project)"
  default = "cloud-defend-integration-testing"
}
