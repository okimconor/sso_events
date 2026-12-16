app_name = "sso_events"
app_title = "SSO Events"
app_publisher = "Codeclusion"
app_description = "Record SSO logins with Authelia group claims"
app_email = "admin@codeclusion.internal"
app_license = "mit"

before_request = ["sso_events.patch.apply"]