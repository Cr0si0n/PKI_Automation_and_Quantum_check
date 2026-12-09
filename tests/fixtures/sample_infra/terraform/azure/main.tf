resource "azurerm_application_gateway" "portal" {
  name = "portal-agw"
  ssl_certificate {
    name     = "portal"
    data     = filebase64("portal.pfx")
    password = var.pfx_password
  }
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20150501"
  }
  # portal.example.com
}
resource "azurerm_application_gateway" "hr" {
  name = "hr-agw"
  ssl_certificate {
    name                = "hr"
    key_vault_secret_id = "https://kv-prod.vault.azure.net/secrets/hr-cert"
  }
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }
}
resource "azurerm_key_vault_certificate" "hr" {
  name = "hr-cert"
  certificate_policy {
    issuer_parameters { name = "DigiCert" }
    lifetime_action {
      action { action_type = "AutoRenew" }
      trigger { days_before_expiry = 30 }
    }
  }
}
