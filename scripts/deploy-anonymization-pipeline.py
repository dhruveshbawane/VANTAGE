#!/usr/bin/env python3
"""Deploy the private registry snapshot into the shared live Elasticsearch pipeline.

usage: deploy-anonymization-pipeline.py --check             simulate only, publish nothing
       deploy-anonymization-pipeline.py                     simulate, back up, publish, compare; restores by itself on a mismatch
       deploy-anonymization-pipeline.py --rollback BACKUP   publish a saved pipeline again
"""
import ipaddress
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRETS = pathlib.Path(os.environ.get("VANTAGE_SECRETS_DIR", ROOT / "secrets"))
REGISTRY = SECRETS / "ip-anonymization-registry.json"
BACKUPS = ROOT / "backups"

def docker_curl(args, data=None):
    command = ["docker", "exec"]
    if data is not None:
        command += ["-i"]
    command += ["vantage-elasticsearch-1", "bash", "-lc",
                'curl -sS --cacert config/certs/ca.crt -u "elastic:$ELASTIC_PASSWORD" ' + args]
    result = subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace") or "Elasticsearch request failed")
    return result.stdout

PIPELINE = "'https://localhost:9200/_ingest/pipeline/vantage-public-anonymization'"

def publish(definition):
    """Store a pipeline definition and report whether Elasticsearch now holds exactly that definition."""
    definition = {k: v for k, v in definition.items() if not k.endswith("_millis")}
    reply = json.loads(docker_curl("-X PUT -H 'Content-Type: application/json' --data-binary @- " + PIPELINE, json.dumps(definition).encode()))
    if reply.get("acknowledged") is not True:
        raise SystemExit("Elasticsearch rejected the pipeline; the previous one is still active: " + str(reply.get("error", {}).get("type")))
    return json.loads(docker_curl(PIPELINE))["vantage-public-anonymization"]["processors"] == definition["processors"]

if sys.argv[1:2] == ["--rollback"] and len(sys.argv) == 3:
    saved = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))["vantage-public-anonymization"]
    if not publish(saved):
        raise SystemExit("ROLLBACK NOT CONFIRMED: the live pipeline differs from the backup")
    print("the saved pipeline is active again")
    raise SystemExit(0)
if sys.argv[1:] not in ([], ["--check"]):
    raise SystemExit(__doc__)

# Every private address without a registration gets the same alias: it stays private, the event is kept,
# and a search for the alias shows that a registration is missing. The registry never assigns these two.
UNREGISTERED_V4, UNREGISTERED_V6 = "203.0.113.254", "2001:db8::ffff:ffff"

def replace_once(source, old, new, label):
    if source.count(old) != 1:
        raise RuntimeError(f"could not uniquely locate {label} in the live pipeline")
    return source.replace(old, new, 1)

with REGISTRY.open(encoding="utf-8") as stream:
    registry = json.load(stream)
for family in ("ipv4", "ipv6"):
    values = list(registry[family].values())
    if len(values) != len(set(values)):
        raise SystemExit(f"registry contains a {family} collision; refusing deployment")
    if {UNREGISTERED_V4, UNREGISTERED_V6} & set(values):
        raise SystemExit("the alias for unregistered addresses is assigned in the registry; refusing deployment")

raw = docker_curl("'https://localhost:9200/_ingest/pipeline/vantage-public-anonymization'")
response = json.loads(raw)
pipeline = json.loads(raw)["vantage-public-anonymization"]  # a separate copy: "response" must stay the original for the backup
script = pipeline["processors"][0]["script"]
source = script["source"]
# "blocked" is the older behaviour, which refused the whole event; "masked" is the current one.
for family in ("IPv4", "IPv6"):
    if not any(f"unregistered private {family}{word}" in source for word in (" blocked", ": masked")):
        raise RuntimeError(f"unrecognized {family} fallback; refusing to modify the live pipeline")
source = source.replace('params.ipv6_map.get(original.toLowerCase())', 'params.ipv6_map.get(canonicalIPv6(original))')
old_ip_lookup = 'String original = text.substring(i, pos);\n        String replacement = ipMap.get(original);'
new_ip_lookup = 'String original = text.substring(i, pos);\n        String canonical = octets[0] + "." + octets[1] + "." + octets[2] + "." + octets[3];\n        String replacement = ipMap.get(canonical);'
if old_ip_lookup in source:
    source = replace_once(source, old_ip_lookup, new_ip_lookup, "canonical IPv4 registry lookup")
elif 'String replacement = ipMap.get(canonical);' not in source:
    raise RuntimeError("unrecognized IPv4 registry lookup; refusing deployment")
# Correct the RFC 4193 ULA and RFC 4291 link-local prefix detection.
old_v6_detect = 'boolean linkLocal = lower.startsWith("fe80:", i);\n    boolean ula = lower.startsWith("fc", i) || lower.startsWith("fd", i);'
new_v6_detect = 'boolean linkLocal = lower.startsWith("fe8", i) || lower.startsWith("fe9", i) || lower.startsWith("fea", i) || lower.startsWith("feb", i);\n    boolean ula = lower.startsWith("fc", i) || lower.startsWith("fd", i);'
if old_v6_detect in source:
    source = replace_once(source, old_v6_detect, new_v6_detect, "IPv6 private-prefix detection")
elif new_v6_detect not in source and "boolean validIPv6(String value)" not in source:
    raise RuntimeError("unrecognized IPv6 private-prefix detection; refusing deployment")
# Redact common credential forms in free text and sensitive structured fields before indexing.
redactor = '''String redactSecrets(String text) {
  String lower = text.toLowerCase();
  List keys = ["password", "passwd", "pwd", "api_key", "api-key", "secret", "token"];
  StringBuilder out = new StringBuilder(); int copied = 0; int i = 0;
  while (i < lower.length()) {
    boolean matched = false;
    for (String key : keys) {
      if (!lower.startsWith(key, i)) { continue; }
      if (i > 0 && tokenChar((int)lower.charAt(i - 1))) { continue; }
      int cursor = i + key.length(); int keyEnd = cursor;
      while (cursor < lower.length() && ((int)lower.charAt(cursor) == 32 || (int)lower.charAt(cursor) == 9)) { cursor++; }
      boolean hasSeparator = cursor > keyEnd;
      if (cursor < lower.length() && ((int)lower.charAt(cursor) == 61 || (int)lower.charAt(cursor) == 58)) {
        hasSeparator = true; cursor++;
        while (cursor < lower.length() && ((int)lower.charAt(cursor) == 32 || (int)lower.charAt(cursor) == 9)) { cursor++; }
      }
      int valueEnd = cursor;
      while (valueEnd < lower.length()) {
        int c = (int)lower.charAt(valueEnd);
        if (c == 32 || c == 9 || c == 10 || c == 13 || c == 44 || c == 59) { break; }
        valueEnd++;
      }
      if (hasSeparator && valueEnd > cursor) {
        out.append(text.substring(copied, cursor)); out.append("[REDACTED]");
        copied = valueEnd; i = valueEnd; matched = true; break;
      }
    }
    if (!matched) { i++; }
  }
  if (copied == 0) { return text; }
  out.append(text.substring(copied)); return out.toString();
}

'''
ipv6_helpers = '''String canonicalIPv6(String input) {
  String value = input.toLowerCase();
  int zone = value.indexOf("%"); if (zone >= 0) { value = value.substring(0, zone); }
  int compression = value.indexOf("::");
  String leftText = compression < 0 ? value : value.substring(0, compression);
  String rightText = compression < 0 ? "" : value.substring(compression + 2);
  String[] left = leftText.length() == 0 ? new String[0] : leftText.splitOnToken(":");
  String[] right = rightText.length() == 0 ? new String[0] : rightText.splitOnToken(":");
  if (compression < 0 && left.length != 8) { return value; }
  if (compression >= 0 && left.length + right.length >= 8) { return value; }
  int[] groups = new int[8];
  for (int i = 0; i < left.length; i++) { groups[i] = Integer.parseInt(left[i], 16); }
  int rightStart = 8 - right.length;
  for (int i = 0; i < right.length; i++) { groups[rightStart + i] = Integer.parseInt(right[i], 16); }
  int bestStart = -1; int bestLength = 1; int runStart = -1; int runLength = 0;
  for (int i = 0; i <= 8; i++) {
    if (i < 8 && groups[i] == 0) { if (runStart < 0) { runStart = i; runLength = 1; } else { runLength++; } }
    else { if (runLength > bestLength) { bestStart = runStart; bestLength = runLength; } runStart = -1; runLength = 0; }
  }
  StringBuilder out = new StringBuilder();
  for (int i = 0; i < 8; i++) {
    if (i == bestStart) { out.append("::"); i += bestLength - 1; continue; }
    if (i > 0 && i != bestStart + bestLength) { out.append(":"); }
    out.append(Integer.toHexString(groups[i]));
  }
  return out.toString();
}

String normalizeLegacyVantageIpv6(String text) {
  String lower = text.toLowerCase(); StringBuilder out = new StringBuilder(); int copied = 0; int from = 0;
  while (from < lower.length()) {
    int at = lower.indexOf("2001:db8::", from); if (at < 0) { break; }
    int end = at + 10;
    while (end < lower.length()) { int c = (int)lower.charAt(end); if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) { break; } end++; }
    int digits = end - (at + 10);
    boolean boundary = end == lower.length() || !tokenChar((int)lower.charAt(end));
    boolean leftOk = at == 0 || !tokenChar((int)lower.charAt(at - 1));
    if (digits > 4 && digits <= 8 && boundary && leftOk) {
      String suffix = lower.substring(at + 10, end);
      while (suffix.length() < 8) { suffix = "0" + suffix; }
      out.append(text.substring(copied, at)); out.append("2001:db8::").append(suffix.substring(0, 4)).append(":").append(suffix.substring(4));
      copied = end; from = end;
    } else { from = at + 10; }
  }
  if (copied == 0) { return text; }
  out.append(text.substring(copied)); return out.toString();
}

'''
if "String canonicalIPv6(String input)" not in source:
    source = replace_once(source, "String redactSecrets(String text) {", ipv6_helpers + "String redactSecrets(String text) {", "IPv6 canonicalization helpers")
if "String redactSecrets(String text)" not in source:
    source = replace_once(source, "String sanitizeText(String text, Map params) {", redactor + "String sanitizeText(String text, Map params) {", "text credential redactor")
source = source.replace('if (i > 0 && tokenChar((int)lower.charAt(i - 1))) { continue; }', 'if (i > 0 && tokenChar((int)lower.charAt(i - 1)) && (int)lower.charAt(i - 1) != 45 && (int)lower.charAt(i - 1) != 47) { continue; }')
source = source.replace('List keys = ["password", "passwd", "pwd", "api_key", "api-key", "secret", "token"];', 'List keys = ["password", "passwd", "pwd", "api_key", "api-key", "apikey", "secret", "token"];')
source = source.replace('((int)lower.charAt(cursor) == 32 || (int)lower.charAt(cursor) == 9)', '((int)lower.charAt(cursor) == 32 || (int)lower.charAt(cursor) == 9 || (int)lower.charAt(cursor) == 10 || (int)lower.charAt(cursor) == 13)')
if 'result = redactSecrets(result);' not in source:
    source = replace_once(source, '  String result = replaceIdentityTokens(text, params.identities);', '  String result = replaceIdentityTokens(text, params.identities);\n  result = redactSecrets(result);', "text credential redaction")
if 'result = normalizeLegacyVantageIpv6(result);' not in source:
    source = replace_once(source, '  result = redactSecrets(result);', '  result = redactSecrets(result);\n  result = normalizeLegacyVantageIpv6(result);', "legacy IPv6 normalization")
structured_new = 'if (value instanceof String) { String keyName = entry.getKey().toString().toLowerCase(); boolean secretKey = keyName.contains("password") || keyName.contains("passwd") || keyName.contains("secret") || keyName.contains("token") || keyName.contains("api_key") || keyName.contains("api-key") || keyName.contains("apikey"); node.put(entry.getKey(), secretKey ? "[REDACTED]" : sanitizeText(value, params)); }'
structured_old = 'if (value instanceof String) { node.put(entry.getKey(), sanitizeText(value, params)); }'
if structured_old in source:
    source = replace_once(source, structured_old, structured_new, "structured secret-field redaction")
elif structured_new not in source:
    source = source.replace('|| keyName.contains("api-key")', '|| keyName.contains("api-key") || keyName.contains("apikey")')
def replace_function(source, signature, body):
    # Replace one top-level Painless function (closing brace is in column 0).
    start = source.index(signature)
    end = source.index("\n}\n", start) + 3
    return source[:start] + body.strip("\n") + "\n" + source[end:]

IDENTITY_FN = '''
String replaceIdentityTokens(String text, Map identities) {
  String result = text;
  for (def entry : identities.entrySet()) {
    String key = entry.getKey().toLowerCase();
    // A key ending in * stands for a fixed prefix followed by digits (generated test accounts).
    boolean numbered = key.endsWith("*");
    if (numbered) { key = key.substring(0, key.length() - 1); }
    String lower = result.toLowerCase();
    if (lower.indexOf(key) < 0) { continue; }
    // The bare project name needs strict boundaries; every other identity is distinctive.
    boolean strict = key == "vantage";
    StringBuilder out = new StringBuilder(); int copied = 0; int from = 0;
    while (from < lower.length()) {
      int at = lower.indexOf(key, from); if (at < 0) { break; }
      int end = at + key.length();
      if (numbered) {
        int digits = end;
        while (digits < lower.length() && (int)lower.charAt(digits) >= 48 && (int)lower.charAt(digits) <= 57) { digits++; }
        if (digits == end) { from = at + 1; continue; }
        end = digits;
      }
      boolean leftOk = at == 0 || !(strict ? tokenChar((int)lower.charAt(at - 1)) : wordChar((int)lower.charAt(at - 1)));
      boolean rightOk = end == lower.length() || !(strict ? tokenChar((int)lower.charAt(end)) : wordChar((int)lower.charAt(end)));
      if (leftOk && rightOk) { out.append(result.substring(copied, at)); out.append(entry.getValue()); copied = end; from = end; }
      else { from = at + 1; }
    }
    if (copied > 0) { out.append(result.substring(copied)); result = out.toString(); }
  }
  return result;
}
'''
# Mapped SIDs become their alias. Any other machine or domain SID loses its identifying part and
# keeps only the final number (RID), so no registration is needed and built-in roles stay visible.
SIDS_FN = '''
String replaceSids(String text, Map sids) {
  if (text.indexOf("S-1-5-21-") < 0 && text.indexOf("s-1-5-21-") < 0) { return text; }
  String result = text;
  for (def entry : sids.entrySet()) {
    String key = entry.getKey().toLowerCase(); String lower = result.toLowerCase();
    StringBuilder out = new StringBuilder(); int copied = 0; int from = 0;
    while (from < lower.length()) {
      int at = lower.indexOf(key, from); if (at < 0) { break; }
      int end = at + key.length();
      if (end == lower.length() || (int)lower.charAt(end) < 48 || (int)lower.charAt(end) > 57) {
        out.append(result.substring(copied, at)); out.append(entry.getValue()); copied = end;
      }
      from = end;
    }
    if (copied > 0) { out.append(result.substring(copied)); result = out.toString(); }
  }
  String lower = result.toLowerCase(); StringBuilder out = new StringBuilder(); int copied = 0; int from = 0;
  while (from < lower.length()) {
    int at = lower.indexOf("s-1-5-21-", from); if (at < 0) { break; }
    int pos = at + 9; int groups = 0; int end = pos; int ridStart = -1;
    while (groups < 4 && pos < lower.length()) {
      int start = pos;
      while (pos < lower.length() && (int)lower.charAt(pos) >= 48 && (int)lower.charAt(pos) <= 57) { pos++; }
      if (pos == start) { break; }
      groups++; end = pos;
      if (groups == 4) { ridStart = start; }
      if (pos < lower.length() && (int)lower.charAt(pos) == 45) { pos++; } else { break; }
    }
    if (groups >= 3) {
      out.append(result.substring(copied, at)); out.append("S-1-5-21-UNMAPPED");
      if (ridStart > 0) { out.append("-").append(result.substring(ridStart, end)); }
      copied = end; from = end;
    } else { from = at + 9; }
  }
  if (copied > 0) { out.append(result.substring(copied)); result = out.toString(); }
  return result;
}
'''
HELPERS_FN = '''boolean wordChar(int c) { return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57); }

String replaceSids(String text, Map sids) {
  if (text.indexOf("S-1-5-21-") < 0 && text.indexOf("s-1-5-21-") < 0) { return text; }
  String result = text;
  for (def entry : sids.entrySet()) {
    String key = entry.getKey().toLowerCase(); String lower = result.toLowerCase();
    StringBuilder out = new StringBuilder(); int copied = 0; int from = 0;
    while (from < lower.length()) {
      int at = lower.indexOf(key, from); if (at < 0) { break; }
      int end = at + key.length();
      if (end == lower.length() || (int)lower.charAt(end) < 48 || (int)lower.charAt(end) > 57) {
        out.append(result.substring(copied, at)); out.append(entry.getValue()); copied = end;
      }
      from = end;
    }
    if (copied > 0) { out.append(result.substring(copied)); result = out.toString(); }
  }
  return result;
}

boolean validIPv6(String value) {
  int compression = value.indexOf("::");
  if (compression >= 0 && value.indexOf("::", compression + 1) >= 0) { return false; }
  int groups = 0; int digits = 0;
  for (int i = 0; i < value.length(); i++) {
    if ((int)value.charAt(i) == 58) {
      if (digits > 0) { groups++; digits = 0; }
      else if (i != compression && i != compression + 1) { return false; }
    } else { digits++; if (digits > 4) { return false; } }
  }
  if (digits > 0) { groups++; }
  else if (compression < 0 || compression != value.length() - 2) { return false; }
  return compression < 0 ? groups == 8 : groups < 8;
}

boolean hexColon(int c) { return (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || c == 58; }

'''
REDACT_FN = '''
String redactSecrets(String text) {
  String lower = text.toLowerCase();
  List keys = ["password", "passwd", "pwd", "api_key", "api-key", "apikey", "secret", "token"];
  boolean candidate = false;
  for (String key : keys) { if (lower.indexOf(key) >= 0) { candidate = true; break; } }
  if (!candidate) { return text; }
  StringBuilder out = new StringBuilder(); int copied = 0; int i = 0; int n = lower.length();
  while (i < n) {
    boolean matched = false;
    for (String key : keys) {
      if (!lower.startsWith(key, i)) { continue; }
      if (i > 0 && tokenChar((int)lower.charAt(i - 1)) && (int)lower.charAt(i - 1) != 45 && (int)lower.charAt(i - 1) != 47) { continue; }
      int cursor = i + key.length(); boolean quotedKey = false;
      if (cursor < n && ((int)lower.charAt(cursor) == 34 || (int)lower.charAt(cursor) == 39)) { quotedKey = true; cursor++; }
      int keyEnd = cursor;
      while (cursor < n && ((int)lower.charAt(cursor) == 32 || (int)lower.charAt(cursor) == 9 || (int)lower.charAt(cursor) == 10 || (int)lower.charAt(cursor) == 13)) { cursor++; }
      boolean hasSeparator = cursor > keyEnd && !quotedKey;
      if (cursor < n && ((int)lower.charAt(cursor) == 61 || (int)lower.charAt(cursor) == 58)) {
        hasSeparator = true; cursor++;
        while (cursor < n && ((int)lower.charAt(cursor) == 32 || (int)lower.charAt(cursor) == 9 || (int)lower.charAt(cursor) == 10 || (int)lower.charAt(cursor) == 13)) { cursor++; }
      }
      if (!hasSeparator) { continue; }
      int quote = 0;
      if (cursor < n && ((int)lower.charAt(cursor) == 34 || (int)lower.charAt(cursor) == 39)) { quote = (int)lower.charAt(cursor); cursor++; }
      int valueEnd = cursor;
      while (valueEnd < n) {
        int c = (int)lower.charAt(valueEnd);
        if (quote != 0 ? c == quote : (c == 32 || c == 9 || c == 10 || c == 13 || c == 44 || c == 59)) { break; }
        valueEnd++;
      }
      if (valueEnd > cursor) {
        out.append(text.substring(copied, cursor)); out.append("[REDACTED]");
        copied = valueEnd; i = valueEnd; matched = true; break;
      }
    }
    if (!matched) { i++; }
  }
  if (copied == 0) { return text; }
  out.append(text.substring(copied)); return out.toString();
}
'''
SANITIZE_FN = '''
String sanitizeText(String text, Map params) {
  String result = replaceSids(text, params.sids);
  result = replaceIdentityTokens(result, params.identities);
  result = redactSecrets(result);
  result = normalizeLegacyVantageIpv6(result);
  result = sanitizeIpv4(result, params.ip_map);
  String lower = result.toLowerCase();
  if (lower.indexOf(":") < 0) { return result; }
  StringBuilder out = new StringBuilder(); int copied = 0; int i = 0;
  while (i + 5 < lower.length()) {
    // fc00::/7 and fe80::/10 always have a full four-digit first group; MAC addresses do not.
    boolean candidate = (int)lower.charAt(i) == 102 && (int)lower.charAt(i + 4) == 58 &&
      (lower.startsWith("fc", i) || lower.startsWith("fd", i) || lower.startsWith("fe8", i) || lower.startsWith("fe9", i) || lower.startsWith("fea", i) || lower.startsWith("feb", i));
    if (candidate && (i == 0 || !wordChar((int)lower.charAt(i - 1)))) {
      int end = i;
      while (end < lower.length() && hexColon((int)lower.charAt(end))) { end++; }
      if (end - i > 2 && (int)lower.charAt(end - 1) == 58 && (int)lower.charAt(end - 2) != 58) { end--; }
      int begin = i;
      while (begin > 0 && hexColon((int)lower.charAt(begin - 1))) { begin--; }
      boolean partOfLonger = begin < i && validIPv6(lower.substring(begin, end));
      String original = lower.substring(i, end);
      if (!partOfLonger && validIPv6(original)) {
        String replacement = params.ipv6_map.get(canonicalIPv6(original));
        if (replacement == null) { replacement = "UNREGISTERED_V6"; } // unregistered private IPv6: masked, never stored
        out.append(result.substring(copied, i)); out.append(replacement);
        copied = end; i = end; continue;
      }
    }
    i++;
  }
  if (copied > 0) { out.append(result.substring(copied)); result = out.toString(); }
  return result;
}
'''
source = replace_function(source, "String replaceIdentityTokens(", IDENTITY_FN)
source = replace_function(source, "String redactSecrets(", REDACT_FN)
source = replace_function(source, "String sanitizeText(", SANITIZE_FN.replace("UNREGISTERED_V6", UNREGISTERED_V6))
IPV4_BLOCK = '''        if (replacement == null) {
          throw new IllegalArgumentException("unregistered private IPv4 blocked by VANTAGE anonymization policy");
        }
'''
if IPV4_BLOCK in source:
    source = replace_once(source, IPV4_BLOCK, f'        if (replacement == null) {{ replacement = "{UNREGISTERED_V4}"; }} // unregistered private IPv4: masked, never stored\n', "IPv4 fallback")
if "boolean wordChar(int c)" not in source:
    source = replace_once(source, "String principalAlias(", HELPERS_FN + "String principalAlias(", "text helpers")
source = replace_function(source, "String replaceSids(", SIDS_FN)

# Some integrations leave a leading space in the account name, which would split one alias into two.
USER_ANCHOR = "def user = ctx.user instanceof Map ? ctx.user : null;\n"
USER_TRIM = '''if (user != null && user.name instanceof String) { user.name = user.name.trim(); }
if (ctx.related instanceof Map && ctx.related.user instanceof List) {
  for (int i = 0; i < ctx.related.user.size(); i++) { if (ctx.related.user.get(i) instanceof String) { ctx.related.user.set(i, ctx.related.user.get(i).trim()); } }
}
'''
if USER_TRIM not in source:
    source = replace_once(source, USER_ANCHOR, USER_ANCHOR + USER_TRIM, "account name trimming")

# Invented accounts used by the lab tests, kept private with the other mappings. Existing mappings are never changed.
TEST_ACCOUNTS = SECRETS / "lab-test-accounts.json"
LAB_TEST_ACCOUNTS = json.loads(TEST_ACCOUNTS.read_text(encoding="utf-8")) if TEST_ACCOUNTS.exists() else {}
for name, alias in LAB_TEST_ACCOUNTS.items():
    if script["params"]["identities"].setdefault(name, alias) != alias or list(script["params"]["identities"].values()).count(alias) != 1:
        raise SystemExit(f"test account mapping conflicts with an existing one: {alias}")

# Directory accounts registered with register-anonymization-identity.py. A name and its SID share one alias.
ADDITIONS = SECRETS / "identity-additions.json"
if ADDITIONS.exists():
    additions = json.loads(ADDITIONS.read_text(encoding="utf-8"))
    for kind in ("identities", "sids"):
        for original, alias in additions[kind].items():
            if script["params"][kind].setdefault(original, alias) != alias:
                raise SystemExit(f"registered {kind} entry conflicts with an existing mapping: {alias}")

def self_test(candidate, registry):
    # Simulate the candidate pipeline before publishing it. Originals come from private state only.
    params = candidate["processors"][0]["script"]["params"]
    v4, v4_alias = next(iter(registry["ipv4"].items()))
    v6, v6_alias = next((a, b) for a, b in registry["ipv6"].items() if not a.endswith("::"))
    prefix = next((a for a in registry["ipv6"] if a.endswith("::")), None)
    sid, sid_alias = next(iter(params["sids"].items()))
    ids = params["identities"]
    # One endpoint and the DNS domain from your own mappings; both must be present.
    host, host_alias = next((n, a) for n, a in ids.items() if a.startswith("ENDPOINT-") and "." not in n)
    domain, domain_alias = next((n, a) for n, a in ids.items() if a.startswith("DOMAIN-") and "." in n)
    def free(network):
        return next(str(h) for h in ipaddress.ip_network(network).hosts() if str(h) not in registry["ipv4"])
    mac = "fc:fd:fe:80:12:34"
    other = "S-1-5-21-" + "1-22-333"  # invented, unmapped domain
    cases = [
        ("ipv4 text", f"src={v4}:443", f"src={v4_alias}:443"),
        ("ipv6 text", f"ip:{v6}/64", f"ip:{v6_alias}/64"),
        ("ipv6 uppercase", v6.upper(), v6_alias),
        ("mac is not ipv6", mac, mac),
        ("public addresses kept", "8.8.8.8 2606:4700::1111 127.0.0.1 ::1", "8.8.8.8 2606:4700::1111 127.0.0.1 ::1"),
        ("sid in registry path", f"HKU\\{sid}_Classes\\X", f"HKU\\{sid_alias}_Classes\\X"),
        ("longer sid is not the mapped one", sid + "9", "S-1-5-21-UNMAPPED-" + sid.rsplit("-", 1)[1] + "9"),
        ("unmapped account sid", f"id {other}-1105, ok", "id S-1-5-21-UNMAPPED-1105, ok"),
        ("unmapped sid lowercase in path", f"hku\\{other.lower()}-500_classes", "hku\\S-1-5-21-UNMAPPED-500_classes"),
        ("unmapped domain sid without rid", f"({other})", "(S-1-5-21-UNMAPPED)"),
        ("mapped and unmapped sid together", f"{sid} {other}-512", f"{sid_alias} S-1-5-21-UNMAPPED-512"),
        ("built-in group sid kept", "S-1-5-32-544 S-1-0-0", "S-1-5-32-544 S-1-0-0"),
        ("domain suffix", f"_ldap._tcp.dc._msdcs.{domain}.", f"_ldap._tcp.dc._msdcs.{domain_alias}."),
        ("fqdn", f"{host.upper()}.{domain}", f"{host_alias}.{domain_alias}"),
        ("embedded hostname", f"Install-{host.upper()}.ps1", f"Install-{host_alias}.ps1"),
        ("project name in marker kept", "VANTAGE_ANON_TEST", "VANTAGE_ANON_TEST"),
        ("builtin kept", "NT AUTHORITY\\SYSTEM S-1-5-18", "NT AUTHORITY\\SYSTEM S-1-5-18"),
        ("key=value", "password=Example-1 next", "password=[REDACTED] next"),
        ("switch value", "tool --password Example-1 -v", "tool --password [REDACTED] -v"),
        ("json secret", '{"api_key": "Example 1", "a": 1}', '{"api_key": "[REDACTED]", "a": 1}'),
    ] + [(f"identity {alias}", f"user {name.replace('*', '205338')} x", f"user {alias} x") for name, alias in ids.items()] + [
        ("numbered prefix without digits kept", "VANTAGE-TEST-abc", "VANTAGE-TEST-abc")]
    if prefix:
        cases.append(("ipv6 network prefix", f"| {prefix}/64 |", f"| {registry['ipv6'][prefix]}/64 |"))
    masked = [("unregistered " + n, free(n), UNREGISTERED_V4) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]
    masked += [("unregistered ULA", "fd12:3456:789a::dead", UNREGISTERED_V6), ("unregistered link-local", "fe80::dead:beef:1:2", UNREGISTERED_V6)]
    cases += [(name, f"x {address} y", f"x {alias} y") for name, address, alias in masked]
    docs = [{"_source": {"message": t, "nested": {"list": [t]}}} for _, t, _ in cases]
    docs.append({"_source": {"db": {"password": "Example-1"}, "user": {"name": "SYSTEM"}}})
    spaced, spaced_alias = next((n, a) for n, a in ids.items() if a.startswith("LAB-TEST-USER-") and not n.endswith("*"))
    docs.append({"_source": {"user": {"name": " " + spaced}, "related": {"user": [" " + spaced, "root"]}}})
    reply = json.loads(docker_curl("-X POST -H 'Content-Type: application/json' --data-binary @- 'https://localhost:9200/_ingest/pipeline/_simulate'",
                                   json.dumps({"pipeline": {"processors": candidate["processors"]}, "docs": docs}).encode()))
    if "docs" not in reply:
        raise SystemExit("candidate pipeline rejected: " + json.dumps(reply)[:1500])
    results, failed = reply["docs"], []
    for (name, _, expected), got in zip(cases, results):
        src = got.get("doc", {}).get("_source", {})
        if src.get("message") != expected or src.get("nested", {}).get("list") != [expected]:
            failed.append(name)
    if results[-1].get("doc", {}).get("_source") != {"user": {"name": spaced_alias}, "related": {"user": [spaced_alias, "root"]}}:
        failed.append("account name with leading space")
    if results[-2].get("doc", {}).get("_source") != {"db": {"password": "[REDACTED]"}, "user": {"name": "SYSTEM"}}:
        failed.append("structured secret field")
    print(f"pipeline self-test: {len(docs) - len(failed)}/{len(docs)} passed")
    if failed:
        raise SystemExit("self-test failed, nothing deployed: " + ", ".join(failed))

# A private range prefix must have a valid token boundary; the registry lookup masks unregistered addresses.
script["source"] = source
script["params"]["ip_map"] = registry["ipv4"]
script["params"]["ipv6_map"] = registry["ipv6"]
pipeline["description"] = "VANTAGE registry-backed public anonymization; unknown private IPs are masked."
pipeline.pop("created_date_millis", None)
pipeline.pop("modified_date_millis", None)

self_test(pipeline, registry)
if "--check" in sys.argv[1:]:
    raise SystemExit(0)

stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
BACKUPS.mkdir(mode=0o700, exist_ok=True)
os.chmod(BACKUPS, 0o700)
backup = BACKUPS / f"anonymization-registry-pre-{stamp}.json"
backup.write_bytes(json.dumps(response, indent=2).encode() + b"\n")
os.chmod(backup, 0o600)
registry_backup = BACKUPS / f"ip-anonymization-registry-{stamp}.json"
shutil.copyfile(REGISTRY, registry_backup)
os.chmod(registry_backup, 0o600)
if not publish(pipeline):
    restored = publish(response["vantage-public-anonymization"])
    raise SystemExit("the live pipeline differs from the tested one; previous pipeline " + ("restored" if restored else f"NOT RESTORED, use --rollback {backup}"))
print(f"Deployed registry-backed shared pipeline; private pipeline backup: {backup}")
print(f"Private registry backup: {registry_backup}")
print(f"Registered IPv4={len(registry['ipv4'])}, IPv6={len(registry['ipv6'])}")
