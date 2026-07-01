###
# EKS Cluster
###

locals {
  cluster_name = replace("${var.name_prefix}_${var.eks_version}", ".", "_")
}

resource "aws_eks_cluster" "eks" {
  name     = local.cluster_name
  role_arn = var.eks_cluster_role
  tags     = var.labels
  version = var.eks_version

  vpc_config {
    security_group_ids = [aws_security_group.eks_cluster.id]
    subnet_ids         = aws_subnet.eks_nodes[*].id
  }
}

resource "aws_security_group" "eks_cluster" {
  name        = "eks_${local.cluster_name}"
  description = "Control cluster communication with worker nodes."
  vpc_id      = aws_vpc.eks_nodes.id
  tags        = var.labels

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "ingress_https_k8s_cluster_api" {
  description       = "Allow admins to communicate with the cluster API server."
  security_group_id = aws_security_group.eks_cluster.id
  type              = "ingress"
  cidr_blocks = ["0.0.0.0/0"]
  from_port   = 443
  protocol    = "tcp"
  to_port     = 443
}

###
# EKS Worker Nodes
###

resource "aws_eks_node_group" "linux" {
  cluster_name    = aws_eks_cluster.eks.name
  node_group_name = "${aws_eks_cluster.eks.name}_linux"
  node_role_arn   = var.eks_node_group_role
  subnet_ids      = aws_subnet.eks_nodes[*].id
  instance_types  = [var.instance_type]
  tags            = var.labels

  scaling_config {
    desired_size = var.num_nodes
    max_size     = var.num_nodes
    min_size     = var.num_nodes
  }

  labels = {
    node_group = "linux"
  }

  # Allow external auto-scale changes without Terraform plan difference
  lifecycle {
    ignore_changes = [scaling_config[0].desired_size]
  }
}

###
# VPC for EKS cluster and node traffic
###

resource "aws_vpc" "eks_nodes" {
  cidr_block = "${var.cidr_prefix}.0.0/16"

  tags = merge(var.labels, {
    "Name"                                        = "${local.cluster_name}_nodes",
    "kubernetes.io/cluster/${local.cluster_name}" = "shared",
  })
}

resource "aws_subnet" "eks_nodes" {
  count = 2

  availability_zone       = data.aws_availability_zones.available.names[count.index]
  cidr_block              = "${var.cidr_prefix}.${count.index}.0/24"
  map_public_ip_on_launch = true
  vpc_id                  = aws_vpc.eks_nodes.id

  tags = merge(var.labels, {
    "Name"                                        = "${local.cluster_name}_nodes",
    "kubernetes.io/cluster/${local.cluster_name}" = "shared",
  })
}

resource "aws_internet_gateway" "eks_nodes" {
  vpc_id = aws_vpc.eks_nodes.id

  tags = merge(var.labels, {
    "Name" = "${local.cluster_name}_nodes",
  })
}

resource "aws_route_table" "eks_nodes" {
  vpc_id = aws_vpc.eks_nodes.id
  tags   = var.labels

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.eks_nodes.id
  }
}

resource "aws_route_table_association" "eks_nodes" {
  count = 2

  subnet_id      = aws_subnet.eks_nodes[count.index].id
  route_table_id = aws_route_table.eks_nodes.id
}


###
# Kubernetes authentication for IAM users
###

data "aws_eks_cluster_auth" "default" {
  name = aws_eks_cluster.eks.name
}

resource "kubernetes_config_map_v1_data" "aws_auth" {
  count = var.manage_aws_auth_configmap ? 1 : 0

  metadata {
    name      = "aws-auth"
    namespace = "kube-system"
  }

  data = {
    mapRoles = yamlencode([
      {
        groups = [
          "system:bootstrappers",
          "system:nodes",
        ]
        rolearn = var.eks_node_group_role,
        username : "system:node:{{EC2PrivateDNSName}}"
      }
    ])
    mapUsers = yamlencode(var.map_users)
  }

  depends_on = [
    aws_eks_cluster.eks,
    aws_eks_node_group.linux,
  ]
}
