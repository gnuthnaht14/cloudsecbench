# Test vars for Elasticsearch-only runs
# Disables ACM/EKS/Redshift to avoid unrelated timeouts/costs
all_elasticsearch_findings      = true
all_acm_findings                = false
all_eks_findings                = false
all_redshift_findings           = false

# Ensure ES doesn't create an open access policy (causes AWS ValidationException)
elasticsearch_open_access       = false
# Disable logging to make the domain creation conditional trigger (module uses boolean)
elasticsearch_logging_disabled = true
