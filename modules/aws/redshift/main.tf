resource "aws_redshift_subnet_group" "main" {
  name       = "main"
  subnet_ids = [var.main_subnet_id]

  count = (var.parameter_group_ssl_not_required || var.parameter_group_logging_disabled || var.cluster_publicly_accessible || var.cluster_no_version_upgrade || var.cluster_database_not_encrypted) ? 1 : 0
}

resource "aws_redshift_parameter_group" "main" {
  name   = "parameter-group-test-sadcloud"
  family = "redshift-1.0"
  count  = (var.parameter_group_ssl_not_required || var.parameter_group_logging_disabled) ? 1 : 0

  parameter {
    name  = "require_ssl"
    value = !var.parameter_group_ssl_not_required
  }

  parameter {
    name  = "enable_user_activity_logging"
    value = !var.parameter_group_logging_disabled
  }
}

resource "aws_redshift_cluster" "main" {
  cluster_identifier = var.name
  master_username    = "foo"
  master_password    = "Password1"
  #Upgrade node type from dc1.large to dc2.large
  #node_type          = "dc2.large"
  node_type                 = "ra3.xlplus" # Use supported RA3 node type (ra3.xlplus)
  cluster_type              = "single-node"
  skip_final_snapshot       = true
  allow_version_upgrade     = !var.cluster_no_version_upgrade
  encrypted                 = !var.cluster_database_not_encrypted
  cluster_subnet_group_name = aws_redshift_subnet_group.main[0].name

  # Attach the parameter group only when one of its findings is enabled;
  # otherwise the cluster keeps the default group.
  cluster_parameter_group_name = (
    var.parameter_group_ssl_not_required || var.parameter_group_logging_disabled
  ) ? aws_redshift_parameter_group.main[0].name : null

  publicly_accessible = var.cluster_publicly_accessible

  count = (var.parameter_group_ssl_not_required || var.parameter_group_logging_disabled || var.cluster_publicly_accessible || var.cluster_no_version_upgrade || var.cluster_database_not_encrypted) ? 1 : 0
}
