locals {
  cluster_ca_certificate = base64decode(google_container_cluster.primary.master_auth[0].cluster_ca_certificate)
  cluster_endpoint = "https://${google_container_cluster.primary.endpoint}"
  location =  "${var.region}-${var.zone}"
}

resource "google_container_cluster" "primary" {
  name = var.name
  location = local.location

  release_channel {
    channel = var.release_channel
  }

  network = var.network
  subnetwork = var.subnet

  resource_labels = {
    division = "engineering"
    org = "security"
    team = "cni"
    project = var.project_label
    managed-by = "terraform-cni"
  }


  # Initial Node pool will be replaced immediately, but cluster must be created with one
  initial_node_count = 1
  remove_default_node_pool = true
}

resource "google_container_node_pool" "primary_nodes" {
  name = "primary-node-pool"
  location = local.location
  cluster = google_container_cluster.primary.name
  node_count = var.num_nodes

  node_config {
    machine_type = var.machine_type
    disk_size_gb = 100
    image_type = var.image_type
  }
}
