provider "kubernetes" {
  host                   = module.gke.host
  token                  = data.google_client_config.provider.access_token
  cluster_ca_certificate = module.gke.ca_certificate
}

module "gke" {
  source          = "../../../test/integration/infra/providers/gcp/modules/gke"
  name            = var.name
  zone            = var.zone
  region          = var.region
  network         = google_compute_network.vpc.name
  subnet          = google_compute_subnetwork.subnet.name
  release_channel = var.release_channel
  image_type      = var.image_type
  machine_type    = var.machine_type
  num_nodes       = var.num_nodes
  project_label   = var.project_label
}

resource "google_compute_network" "vpc" {
  name                    = var.vpc_name
  auto_create_subnetworks = "false"
}

resource "google_compute_subnetwork" "subnet" {
  name          = var.subnet_name
  region        = var.region
  network       = google_compute_network.vpc.name
  ip_cidr_range = "192.168.0.0/18"
}

