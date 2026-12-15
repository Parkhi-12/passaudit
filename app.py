"""
PassAudit - a password security auditing toolkit.

A small Flask web application that bundles four offline/privacy-preserving
password security checks behind one UI:

  - Hash Identifier     : work out what algorithm produced an unknown hash
  - Hash Cracker        : dictionary and brute-force attacks against a hash
  - Strength Analyser   : entropy, crack-time estimate and advice for a password
  - Breach Check        : look a password up in Have I Been Pwned (k-anonymity)

It also assembles the findings into a CWE-mapped HTML audit report.

Educational use only. Run it against your own hashes on your own machine.
"""

import os

from flask import Flask, render_template, request, session, Response

import config
from core import hash_identifier, cracker, strength, breach_check
from reporting import report

app = Flask(__name__)
app.secret_key = os.environ.get("PASSAUDIT_SECRET", "passaudit-lab-dev-key")

WORDLIST = config.WORDLIST


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/identify", methods=["GET", "POST"])
def identify():
    result = None
    value = ""
    if request.method == "POST":
        value = request.form.get("hash_value", "").strip()
        result = {
            "input": value,
            "length": hash_identifier.length_of(value),
            "candidates": hash_identifier.identify(value),
        }
    return render_template("identify.html", result=result, value=value)


@app.route("/crack", methods=["GET", "POST"])
def crack():
    result = None
    form = {"hash_value": "", "algo": "md5", "mode": "dictionary"}
    if request.method == "POST":
        form["hash_value"] = request.form.get("hash_value", "").strip()
        form["algo"] = request.form.get("algo", "md5")
        form["mode"] = request.form.get("mode", "dictionary")

        if form["mode"] == "brute":
            result = cracker.brute_force(form["hash_value"], form["algo"], max_length=4)
        else:
            result = cracker.dictionary_attack(
                form["hash_value"], form["algo"], WORDLIST, use_rules=True)

        # Record a cracked hash as a finding for the report
        if result.get("found"):
            _add_finding({
                "title": f"{form['algo'].upper()} hash cracked to '{result['password']}'",
                "severity": "High",
                "detail": f"Recovered in {result['attempts']} attempts "
                          f"({result['seconds']}s). The hash offered no meaningful "
                          f"resistance to an offline attack.",
                "cwe_key": "fast_hash",
            })
    return render_template("crack.html", result=result, form=form,
                           algos=cracker.SUPPORTED)


@app.route("/strength", methods=["GET", "POST"])
def strength_view():
    result = None
    password = ""
    if request.method == "POST":
        password = request.form.get("password", "")
        result = strength.analyse(password, WORDLIST)
        if result and (result["is_common"] or result["score"] <= 1):
            _add_finding({
                "title": f"Weak password detected (entropy {result['entropy']} bits)",
                "severity": "Critical" if result["is_common"] else "Medium",
                "detail": result["verdict"] + ". " + result["suggestions"][0],
                "cwe_key": "common_password" if result["is_common"] else "weak_password",
            })
    return render_template("strength.html", result=result, password=password)


@app.route("/breach", methods=["GET", "POST"])
def breach():
    result = None
    password = ""
    if request.method == "POST":
        password = request.form.get("password", "")
        result = breach_check.check(password)
        if result.get("breached"):
            _add_finding({
                "title": "Password found in known data breaches",
                "severity": "Critical",
                "detail": f"Seen {result['count']:,} times in breach corpora. "
                          f"This password must not be used anywhere.",
                "cwe_key": "breached",
            })
    return render_template("breach.html", result=result, password=password)


@app.route("/report")
def report_view():
    findings = session.get("findings", [])
    return render_template("report.html", findings=findings, auditor=config.AUDITOR)


@app.route("/report/download")
def report_download():
    findings = session.get("findings", [])
    html_doc = report.build_report(findings, config.AUDITOR)
    return Response(
        html_doc,
        mimetype="text/html",
        headers={"Content-Disposition": "attachment; filename=audit_report.html"},
    )


@app.route("/report/clear")
def report_clear():
    session["findings"] = []
    return render_template("report.html", findings=[], auditor=config.AUDITOR, cleared=True)


def _add_finding(finding):
    findings = session.get("findings", [])
    # Avoid duplicating the exact same finding on repeated submissions
    if finding not in findings:
        findings.append(finding)
        session["findings"] = findings


if __name__ == "__main__":
    print("PassAudit running at http://127.0.0.1:5000")
    app.run(debug=True, host="127.0.0.1", port=5000)
