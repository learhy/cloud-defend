###
## Rapid Channel
###
#provider "kubernetes" {
#  alias                  = "rapid-cos"
#  host                   = module.rapid_cos.cluster_endpoint
#  token                  = data.google_client_config.provider.access_token
#  cluster_ca_certificate = module.rapid_cos.ca_certificate
#}
#
#module "rapid_cos" {
#  source          = "./modules/gke"
#  name            = "lp-integration-rapid-cos"
#  zone            = "a"
#  region          = var.region
#  network         = google_compute_network.vpc.name
#  subnet          = google_compute_subnetwork.rapid_cos_subnet.name
#  release_channel = "RAPID"
#  image_type      = "COS_CONTAINERD"
#}
#
#module "rapid_cos_resources" {
#  source = "../../modules/k8s_resources"
#  providers = {
#    kubernetes = kubernetes.rapid-cos
#  }
#}
#
#resource "google_compute_subnetwork" "rapid_cos_subnet" {
#  name    = "lp-integration-test-rapid-subnet"
#  region  = var.region
#  network = google_compute_network.vpc.name
#  # Ensure range doesn't overlap with other subnets in VPC
#  # (i.e. increment 3rd byte by 4 for each new subnet)
#  ip_cidr_range = "192.168.8.0/22"
#}
#
###
## Regular Channel
###
#provider "kubernetes" {
#  alias                  = "regular-cos"
#  host                   = module.regular_cos.cluster_endpoint
#  token                  = data.google_client_config.provider.access_token
#  cluster_ca_certificate = module.regular_cos.ca_certificate
#}
#
#module "regular_cos" {
#  source          = "./modules/gke"
#  name            = "lp-integration-regular-cos"
#  zone            = "a"
#  region          = var.region
#  network         = google_compute_network.vpc.name
#  subnet          = google_compute_subnetwork.regular_cos_subnet.name
#  release_channel = "REGULAR"
#  image_type      = "COS_CONTAINERD"
#}
#
#module "regular_cos_resources" {
#  source = "../../modules/k8s_resources"
#  providers = {
#    kubernetes = kubernetes.regular-cos
#  }
#}
#
#resource "google_compute_subnetwork" "regular_cos_subnet" {
#  name    = "lp-integration-test-regular-subnet"
#  region  = var.region
#  network = google_compute_network.vpc.name
#  # Ensure range doesn't overlap with other subnets in VPC
#  # (i.e. increment 3rd byte by 4 for each new subnet)
#  ip_cidr_range = "192.168.4.0/22"
#}
#
###
## Stable Channel
###
#provider "kubernetes" {
#  alias                  = "stable-cos"
#  host                   = module.stable_cos.cluster_endpoint
#  token                  = data.google_client_config.provider.access_token
#  cluster_ca_certificate = module.stable_cos.ca_certificate
#}
#
#module "stable_cos" {
#  source          = "./modules/gke"
#  name            = "lp-integration-stable-cos"
#  zone            = "a"
#  region          = var.region
#  network         = google_compute_network.vpc.name
#  subnet          = google_compute_subnetwork.stable_cos_subnet.name
#  release_channel = "STABLE"
#  image_type      = "COS_CONTAINERD"
#}
#
#module "stable_cos_resources" {
#  source = "../../modules/k8s_resources"
#  providers = {
#    kubernetes = kubernetes.stable-cos
#  }
#}
#
#resource "google_compute_subnetwork" "stable_cos_subnet" {
#  name    = "lp-integration-test-stable-subnet"
#  region  = var.region
#  network = google_compute_network.vpc.name
#  # Ensure range doesn't overlap with other subnets in VPC
#  # (i.e. increment 3rd byte by 4 for each new subnet)
#  ip_cidr_range = "192.168.0.0/22"
#}

##
# GCR
##
resource "google_service_account" "gcr_sa" {
  project     = var.project_id
  account_id  = "lp-ci-gcr-sa"
  description = "Grants access to the cloud-native-integration test GCR registry"
}

resource "google_project_iam_member" "gcr_sa_iam" {
  project = var.project_id
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:${google_service_account.gcr_sa.email}"
}

###
## VPC
###
#resource "google_compute_network" "vpc" {
#  name                    = "lp-integration-test-vpc"
#  auto_create_subnetworks = "false"
#}
