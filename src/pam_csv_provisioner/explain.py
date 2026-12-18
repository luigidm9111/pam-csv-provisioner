"""Plain-language explanations: deterministic hints, optional LLM elaboration."""
import json

HINTS = {
    "DUPLICATE": "The same account/asset pair appears twice; later rows would silently overwrite earlier ones.",
    "ASSET_CONFLICT": "One asset name is bound to two different addresses/platforms; the target would be ambiguous.",
    "NAMING": "Names outside the convention break searchability and automation.",
    "PRIV_POLICY": "Elevated access should require approval (or dual approval) rather than a standing policy.",
    "PRIV_NO_EXPIRY": "Privileged grants without an end date tend to become permanent.",
    "PRIV_LONG_EXPIRY": "Long-lived privileged grants widen the exposure window; shorten or re-certify.",
    "GENERIC_ACCOUNT": "Shared-looking account names reduce accountability.",
    "WILDCARD": "Wildcards could match unintended assets.",
    "TOO_MANY_ACCOUNTS": "A large account count on one asset often signals access sprawl.",
}
SYSTEM = ("You help a PAM administrator review validation findings from a CSV. Use only the "
          "findings provided; do not invent assets or policies. Be brief.")


def explain(issues, client=None):
    lines = ["[%s] line %d %s: %s" % (i.severity, i.line, i.code, HINTS.get(i.code, i.message)) for i in issues]
    text = "\n".join(lines)
    if client is not None and client.enabled and issues:
        slim = [{"line": i.line, "code": i.code, "message": i.message} for i in issues]
        try:
            text += "\n\nAI summary (unverified):\n" + client.chat(
                SYSTEM, "Findings:\n%s\nExplain the likely root causes and suggest fixes grouped by theme." % json.dumps(slim))
        except Exception as e:
            text += "\n(AI explanation skipped: %s)" % type(e).__name__
    return text
