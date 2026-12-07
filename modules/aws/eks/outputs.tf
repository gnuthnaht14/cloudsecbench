output "resource_count" {
  value = (
    length(aws_eks_cluster.example) +
    length(aws_iam_role.main) +
    length(aws_iam_role_policy_attachment.example-AmazonEKSClusterPolicy)
  )
}
