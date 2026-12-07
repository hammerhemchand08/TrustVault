"""HTML views. All values from users or storage are escaped at the output boundary."""
from html import escape


def e(value):
    return escape(str(value), quote=True)


def page(title, content, user=None):
    account = ""
    if user:
        account = (f'<span class="identity">{e(user["username"])}</span>'
                   f'{form("/logout", user["csrf"], button("Sign out", "quiet"))}')
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} | TrustVault</title><link rel="stylesheet" href="/style.css"></head>
<body><header><nav><a class="brand" href="/">TrustVault</a><div>{account}</div></nav></header>
<main>{content}</main></body></html>"""


def button(label, style=""):
    return f'<button type="submit" class="{style}">{label}</button>'


def form(action, csrf, fields, upload=False):
    encoding = ' enctype="multipart/form-data"' if upload else ""
    return (f'<form method="post" action="{e(action)}"{encoding}>'
            f'<input type="hidden" name="csrf" value="{e(csrf)}">{fields}</form>')


def auth(mode, csrf, message=""):
    signup = mode == "signup"
    title = "Create an account" if signup else "Sign in"
    other = ('Already a member? <a href="/login">Sign in</a>' if signup else
             'New to TrustVault? <a href="/signup">Create an account</a>')
    feedback = f'<p role="alert" class="error">{e(message)}</p>' if message else ""
    password_hint = '<small>Use 12 to 128 characters.</small>' if signup else ""
    autocomplete = "new-password" if signup else "current-password"
    fields = f"""<label>Username<input name="username" autocomplete="username" required
    minlength="3" maxlength="32"></label>
    <label>Password<input type="password" name="password" required maxlength="128"
    autocomplete="{autocomplete}">{password_hint}</label>{button(title)}"""
    return page(title, f'<section class="auth panel"><h1>{title}</h1>{feedback}'
                f'{form("/" + mode, csrf, fields)}<p>{other}</p></section>')


def dashboard(user, owned, shared):
    upload = form("/upload", user["csrf"], """
        <label for="document-file">Choose a file</label>
        <input id="document-file" type="file" name="document" accept=".pdf,.txt,.png,.jpg,.jpeg" required>
        <small>PDF, TXT, PNG or JPEG · Up to 10 MB</small>
        """ + button("Upload privately"), upload=True)

    def table(items):
        if not items:
            return '<p class="muted">No documents in this section yet.</p>'
        rows = "".join(f'<li><a href="/documents/{doc["id"]}">{e(doc["name"])}</a>'
                       f'<span class="badge">{e(doc["permission"])}</span></li>' for doc in items)
        return f'<ul class="documents">{rows}</ul>'

    return page("My documents", f"""<h1>My documents</h1>
        <div class="workspace"><section class="panel"><h2>Upload a document</h2>{upload}</section>
        <div class="stack">
        <section class="panel"><h2>Owned by you</h2>{table(owned)}</section>
        <section class="panel"><h2>Shared with you</h2>{table(shared)}</section>
        </div></div>""", user)


def detail(user, doc, permission, shares):
    path = f'/documents/{doc["id"]}'
    download = f'<a class="button" href="{path}/download">Download original</a>' if permission != "view" else ""
    view = f'<a class="button secondary" href="{path}/view/1">Open preview</a>' if doc["present"] else ""
    manage = ""
    if shares is not None:
        csrf = user["csrf"]
        controls = form(path + "/share", csrf, """
            <label>Recipient username<input name="recipient" required maxlength="32"></label>
            <label>Permission<select name="permission"><option value="view">View only</option>
            <option value="download">View and download</option></select></label>
            """ + button("Save access"))
        rows = "".join(f'<li><span>{e(share["username"])} <small>{e(share["permission"])}</small></span>'
                       + form(path + "/revoke", csrf,
                              f'<input type="hidden" name="recipient" value="{e(share["username"])}">'
                              + button("Revoke", "quiet")) + "</li>" for share in shares)
        deletion = form(path + "/delete", csrf, """
            <label class="checkbox"><input type="checkbox" name="confirm" value="yes" required>
            Confirm permanent removal of the original</label>""" + button("Delete document", "danger"))
        manage = f"""<div class="stack">
          <section class="panel"><h2>Manage access</h2>{controls}<ul class="documents">{rows}</ul></section>
          <section class="panel"><h2>Audit and removal</h2>
          <p><a href="{path}/audit">Read audit trail</a></p>{deletion}</section></div>"""
    return page(doc["name"], f"""<a class="back" href="/">Back to my documents</a>
      <h1>{e(doc["name"])}</h1><p class="actions">{view}{download}</p>{manage}""", user)


def show_preview(user, doc, number, markup):
    path = f'/documents/{doc["id"]}'
    previous = f'<a href="{path}/view/{number - 1}">Previous page</a>' if number > 1 else ""
    following = f'<a href="{path}/view/{number + 1}">Next page</a>' if number < doc["pages"] else ""
    return page(doc["name"], f"""<a class="back" href="{path}">Back to document</a>
       <h1>{e(doc["name"])}</h1>
       <div class="pagination">{previous}<span>Page {number} of {doc["pages"]}</span>{following}</div>
       <section class="panel preview">{markup}</section>""", user)


def audit(user, doc, entries, integrity):
    rows = "".join("<tr>" + "".join(f"<td>{e(row[field] if row[field] is not None else '—')}</td>"
                   for field in ("seq", "occurred_at", "username", "action", "target", "detail"))
                   + "</tr>" for row in entries)
    alert = '<p class="error" role="alert">The audit integrity check failed.</p>'
    report = '<p class="muted">Audit chain verified.</p>' if integrity else alert
    return page("Audit trail", f"""<a class="back" href="/">Back to my documents</a>
        <h1>Audit trail</h1><p>{e(doc["name"])}</p>{report}
        <section class="panel table"><table><thead><tr><th>Entry</th><th>Time (UTC)</th>
        <th>Actor</th><th>Action</th><th>Recipient</th><th>Detail</th></tr></thead>
        <tbody>{rows}</tbody></table></section>""", user)


