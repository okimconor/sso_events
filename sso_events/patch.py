import frappe
from frappe.utils import oauth

FLAG = "_sso_events_patched"
PROTECTED = {"Administrator", "Guest"}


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
        if result is False:                      # login refused
            return result

        email = user if isinstance(user, str) else getattr(user, "name", None)
        if not email or not frappe.db.exists("User", email):
            return result

        groups = parse_groups(data)
        for step in (sync_roles, record_login):
            try:
                step(email, groups, provider)
            except Exception:
                frappe.log_error(title=f"sso_events: {step.__name__} failed")
        frappe.db.commit()
        return result

    oauth.update_oauth_user = update_oauth_user
    setattr(oauth, FLAG, True)


def parse_groups(data):
    raw = data.get("groups") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    return sorted({g.strip().lower() for g in raw if g and g.strip()})


def get_mapping():
    mapping = {}
    for name in frappe.get_all("SSO Group Mapping", pluck="name"):
        doc = frappe.get_doc("SSO Group Mapping", name)
        mapping[name.strip().lower()] = {r.role for r in doc.roles}
    return mapping


def sync_roles(user, groups, provider):
    if user in PROTECTED:
        return
    if not frappe.get_single("SSO Settings").sync_roles:
        return

    mapping = get_mapping()
    managed = {r for roles in mapping.values() for r in roles}
    wanted = {r for g in groups for r in mapping.get(g, ())}

    doc = frappe.get_doc("User", user)
    current = {r.role for r in doc.roles}
    to_add = wanted - current
    to_remove = (current & managed) - wanted
    if not (to_add or to_remove):
        return

    for row in list(doc.roles):
        if row.role in to_remove:
            doc.remove(row)
    for role in to_add:
        doc.append("roles", {"role": role})

    doc.flags.ignore_permissions = True
    doc.save()


def record_login(user, groups, provider):
    frappe.get_doc({
        "doctype": "SSO Login Event",
        "user": user,
        "provider": provider,
        "groups": ("," + ",".join(groups) + ",") if groups else "",
        "login_time": frappe.utils.now_datetime(),
    }).insert(ignore_permissions=True)
