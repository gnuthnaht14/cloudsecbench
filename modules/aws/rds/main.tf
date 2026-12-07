resource "aws_db_subnet_group" "default" {
  name       = "main"
  subnet_ids = [var.main_subnet_id, var.secondary_subnet_id]
  count      = (var.no_minor_upgrade || var.rds_publicly_accessible || var.backup_disabled || var.storage_not_encrypted || var.single_az) ? 1 : 0
}

resource "aws_db_instance" "main" {
  allocated_storage = 20
  storage_type      = "gp2"
  engine            = "mysql"
  # MySQL 8.4 is the current LTS; the 8.0 branch is past standard support and
  # now incurs Extended Support charges.
  engine_version      = "8.4"
  instance_class      = "db.t3.micro"
  username            = "foo"
  password            = "foobarbaz"
  skip_final_snapshot = true

  auto_minor_version_upgrade = var.no_minor_upgrade ? false : true
  storage_encrypted          = var.storage_not_encrypted ? false : true
  backup_retention_period    = var.backup_disabled ? 0 : 1
  multi_az                   = var.single_az ? false : true
  db_subnet_group_name       = aws_db_subnet_group.default[0].name

  publicly_accessible = var.rds_publicly_accessible

  count = (var.no_minor_upgrade || var.rds_publicly_accessible || var.backup_disabled || var.storage_not_encrypted || var.single_az) ? 1 : 0
}
