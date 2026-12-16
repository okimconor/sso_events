import frappe
from frappe.utils import oauth

FLAG = "_sso_events_patched"


def apply():
    if getattr(oauth, FLAG, False):
        return
    if not hasattr(oauth, "update_oauth_user"):
        frappe.log_error(title="sso_events: update_oauth_user missing, patch not applied")
        setattr(oauth, FLAG, True)
        return

    original = oauth.update_oauth_user

    def update_oauth_user(user, data, provider):
        result = original(user, data, provider)
        if result is False:               # login refused, record nothing
            return result
        try:
            record_login(user, data, provider)
        except Exception:
            frappe.log_error(title="sso_events: recording login failed")
        return result

    oauth.update_oauth_user = update_oauth_user
    setattr(oauth, FLAG, True)


def record_login(user, data, provider):
    raw = data.get("groups") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    groups = sorted({g.strip().lower() for g in raw if g and g.strip()})
    # ",devops,finance," lets webhook conditions use a plain substring check
    stored = ("," + ",".join(groups) + ",") if groups else ""

    frappe.get_doc({
        "doctype": "SSO Login Event",
        "user": user,
        "provider": provider,
        "groups": stored,
        "login_time": frappe.utils.now_datetime(),
    }).insert(ignore_permissions=True)
    frappe.db.commit()    # webhooks are enqueued after commit