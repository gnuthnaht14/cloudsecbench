locals {
  needs_eks = var.out_of_date || var.no_logs || var.publicly_accessible || var.globally_accessible
}

resource "aws_eks_cluster" "example" {
  name     = "example"
  role_arn = aws_iam_role.main[0].arn
  # Kubernetes 1.28 left extended support on 2025-12-01, so AWS now rejects new
  # clusters on it. 1.35 is still in standard support but behind the latest
  # release, which keeps the "out of date" finding observable.
  version = var.out_of_date ? "1.35" : null

  vpc_config {
    subnet_ids = ["${var.main_subnet_id}", "${var.secondary_subnet_id}"]
    # `globally_accessible` implies a public endpoint, and only it opens the
    # endpoint to 0.0.0.0/0. When just `publicly_accessible` is set, keep the
    # endpoint reachable but restricted to a documentation-only range so the
    # two findings stay distinct.
    endpoint_public_access = var.publicly_accessible || var.globally_accessible
    public_access_cidrs = (
      var.globally_accessible ? ["0.0.0.0/0"] : (var.publicly_accessible ? ["203.0.113.0/24"] : null)
    )
  }

  enabled_cluster_log_types = var.no_logs ? [] : ["api", "audit", "authenticator", "controllerManager", "scheduler"]

  depends_on = [
    aws_iam_role_policy_attachment.example-AmazonEKSClusterPolicy,
  ]

  count = local.needs_eks ? 1 : 0
}

resource "aws_iam_role" "main" {
  count = local.needs_eks ? 1 : 0
  name  = "eks-cluster-sadcloud-example"

  assume_role_policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "eks.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
POLICY
}

resource "aws_iam_role_policy_attachment" "example-AmazonEKSClusterPolicy" {
  count      = local.needs_eks ? 1 : 0
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
  role       = aws_iam_role.main[0].name
}
