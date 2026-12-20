D=sso_events/sso_events/doctype
mkdir -p $D/sso_group_role_map $D/sso_settings
touch $D/sso_group_role_map/__init__.py $D/sso_settings/__init__.py

cat > $D/sso_group_role_map/sso_group_role_map.py <<'EOF'
from frappe.model.document import Document


class SSOGroupRoleMap(Document):
    pass
EOF

cat > $D/sso_group_role_map/sso_group_role_map.json <<'EOF'
{
 "actions": [],
 "creation": "2026-12-19 00:00:00.000000",
 "doctype": "DocType",
 "editable_grid": 1,
 "engine": "InnoDB",
 "field_order": ["group", "role"],
 "fields": [
  {"fieldname": "group", "fieldtype": "Data", "in_list_view": 1, "label": "LLDAP Group", "reqd": 1},
  {"fieldname": "role", "fieldtype": "Link", "in_list_view": 1, "label": "Frappe Role", "options": "Role", "reqd": 1}
 ],
 "istable": 1,
 "links": [],
 "modified": "2026-12-19 00:00:00.000000",
 "modified_by": "Administrator",
 "module": "SSO Events",
 "name": "SSO Group Role Map",
 "owner": "Administrator",
 "permissions": [],
 "sort_field": "creation",
 "sort_order": "DESC",
 "states": []
}
EOF

cat > $D/sso_settings/sso_settings.py <<'EOF'
from frappe.model.document import Document


class SSOSettings(Document):
    pass
EOF

cat > $D/sso_settings/sso_settings.json <<'EOF'
{
 "actions": [],
 "creation": "2026-12-19 00:00:00.000000",
 "doctype": "DocType",
 "engine": "InnoDB",
 "field_order": ["sync_roles", "mappings"],
 "fields": [
  {"default": "1", "fieldname": "sync_roles", "fieldtype": "Check", "label": "Sync roles from SSO groups at login"},
  {"fieldname": "mappings", "fieldtype": "Table", "label": "Group to Role Mapping", "options": "SSO Group Role Map"}
 ],
 "issingle": 1,
 "links": [],
 "modified": "2026-12-19 00:00:00.000000",
 "modified_by": "Administrator",
 "module": "SSO Events",
 "name": "SSO Settings",
 "owner": "Administrator",
 "permissions": [{"create": 1, "read": 1, "role": "System Manager", "write": 1}],
 "sort_field": "creation",
 "sort_order": "DESC",
 "states": []
}
EOF

cat > sso_events/patch.py <<'EOF'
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


def sync_roles(user, groups, provider):
    if user in PROTECTED:
        return
    settings = frappe.get_single("SSO Settings")
    if not settings.sync_roles:
        return

    mapping = {}
    for row in settings.mappings:
        mapping.setdefault(row.group.strip().lower(), set()).add(row.role)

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
EOF
