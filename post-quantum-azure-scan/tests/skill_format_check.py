#!/usr/bin/env python3
"""Checks that a skill folder meets the rules Claude and OpenAI Codex share for skills. Standard library only.

  skill_format_check.py SKILL_FOLDER [EXPECTED_NAME]

The rules, and where each comes from:
  - SKILL.md opens with YAML front matter holding name and description (both agents)
  - name is lowercase letters, digits and hyphens, at most 64 characters (Agent Skills format)
  - description is one line of at most 1,024 characters (Codex skips a skill whose description is longer)
    and has no angle brackets (Claude's packager refuses them)
  - both values are plain YAML scalars that any YAML reader takes as text
  - no other front matter keys, so neither agent meets one it does not know
  - SKILL.md is under 200 lines, so an agent that reads files in pages gets it whole
  - agents/openai.yaml, the listing for Codex, has the keys Codex documents
  - every path named in the "What is here" table exists

Prints what is wrong and exits 1, or prints nothing and exits 0.
"""
import os
import re
import sys

NAME_LIMIT, DESCRIPTION_LIMIT, LINE_LIMIT = 64, 1024, 200
YAML_TOP_KEYS = {"interface", "policy", "dependencies"}
INTERFACE_KEYS = {"display_name", "short_description", "icon_small", "icon_large", "brand_color", "default_prompt"}


def plain_scalar_problem(value):
    """Why a YAML reader would not take this unquoted value as plain text, or None."""
    if not value:
        return "is empty"
    if value != value.strip():
        return "has spaces at an end"
    if value[0] in "\"'[]{}>|*&!%@`#,?-:" and not re.match(r"^-\w", value):
        return "starts with a character YAML treats specially"
    if ": " in value or value.endswith(":"):
        return "contains a colon followed by a space"
    if " #" in value:
        return "contains a space followed by #"
    if value.lower() in ("true", "false", "yes", "no", "null", "~") or re.match(r"^[-+]?[0-9.]+$", value):
        return "would be read as something other than text"
    return None


def front_matter(text):
    lines = text.split("\n")
    if lines[0] != "---":
        return None, "SKILL.md does not open with ---"
    try:
        end = lines.index("---", 1)
    except ValueError:
        return None, "the front matter of SKILL.md is not closed with ---"
    fields = {}
    for line in lines[1:end]:
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*): (.*)$", line)
        if not match:
            return None, "front matter line is not 'key: value' on one line: %r" % line[:60]
        if match.group(1) in fields:
            return None, "front matter key %s appears twice" % match.group(1)
        fields[match.group(1)] = match.group(2)
    return fields, None


def check_openai_yaml(path, name):
    problems = []
    if not os.path.isfile(path):
        return ["agents/openai.yaml is missing"]
    text = open(path, encoding="utf-8").read()
    if "\t" in text:
        problems.append("agents/openai.yaml has a tab; YAML wants spaces")
    top, inside = [], {}
    section = None
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"^([a-z_]+):\s*$", line)
        if match:
            section = match.group(1)
            top.append(section)
            inside[section] = {}
            continue
        match = re.match(r"^  ([a-z_]+): (.+)$", line)
        if match and section:
            inside[section][match.group(1)] = match.group(2)
            continue
        if section != "dependencies":
            problems.append("agents/openai.yaml has a line this check cannot place: %r" % line[:60])
    if not set(top) <= YAML_TOP_KEYS:
        problems.append("agents/openai.yaml has sections Codex does not document: %s" % sorted(set(top) - YAML_TOP_KEYS))
    interface = inside.get("interface", {})
    if not set(interface) <= INTERFACE_KEYS:
        problems.append("interface has keys Codex does not document: %s" % sorted(set(interface) - INTERFACE_KEYS))
    for key in ("display_name", "short_description", "default_prompt"):
        value = interface.get(key, "")
        if not re.match(r'^"[^"\\]+"$', value):
            problems.append("interface.%s should be a double-quoted string" % key)
    if "$" + name not in interface.get("default_prompt", ""):
        problems.append("interface.default_prompt should call the skill as $%s" % name)
    implicit = inside.get("policy", {}).get("allow_implicit_invocation")
    if implicit not in (None, "true", "false"):
        problems.append("policy.allow_implicit_invocation should be true or false")
    try:
        import yaml   # only when it happens to be installed: a second opinion from a real YAML reader
        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict) or not isinstance(loaded.get("interface"), dict):
            problems.append("agents/openai.yaml does not parse to the expected shape")
    except ImportError:
        pass
    except Exception as problem:
        problems.append("agents/openai.yaml is not valid YAML: %s" % problem)
    return problems


def check(folder, expected_name=None):
    path = os.path.join(folder, "SKILL.md")
    if not os.path.isfile(path):
        return ["no SKILL.md in %s" % folder]
    raw = open(path, "rb").read()
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
        return ["SKILL.md has a byte order mark or Windows line endings"]
    text = raw.decode("utf-8")
    fields, problem = front_matter(text)
    if problem:
        return [problem]
    problems = []
    if set(fields) != {"name", "description"}:
        problems.append("front matter should hold name and description only, found %s" % sorted(fields))
        return problems
    name, description = fields["name"], fields["description"]
    if not re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", name) or len(name) > NAME_LIMIT:
        problems.append("name must be lowercase letters, digits and single hyphens, at most %d characters" % NAME_LIMIT)
    if expected_name and name != expected_name:
        problems.append("name is %s but the folder is %s" % (name, expected_name))
    if len(description) > DESCRIPTION_LIMIT or len(description.encode("utf-8")) > DESCRIPTION_LIMIT:
        problems.append("description is %d characters; the limit is %d" % (len(description), DESCRIPTION_LIMIT))
    if "<" in description or ">" in description:
        problems.append("description has an angle bracket")
    for label, value in (("name", name), ("description", description)):
        why = plain_scalar_problem(value)
        if why:
            problems.append("%s %s, so a YAML reader may not take it as text" % (label, why))
    try:
        import yaml
        loaded = yaml.safe_load("\n".join(text.split("\n")[1:text.split("\n").index("---", 1)]))
        if loaded != {"name": name, "description": description}:
            problems.append("a YAML reader does not read the front matter the way this check does")
    except ImportError:
        pass
    except Exception as problem:
        problems.append("the front matter is not valid YAML: %s" % problem)
    lines = text.count("\n") + 1
    if lines > LINE_LIMIT:
        problems.append("SKILL.md is %d lines; keep it under %d" % (lines, LINE_LIMIT))
    for line in text.split("\n"):
        match = re.match(r"^\| `([^`]+)` \|", line)
        if match and not os.path.exists(os.path.join(folder, match.group(1))):
            problems.append("SKILL.md names %s, which is not in the skill" % match.group(1))
    problems += check_openai_yaml(os.path.join(folder, "agents", "openai.yaml"), name)
    return problems


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    found = check(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    if found:
        print("; ".join(found))
        sys.exit(1)
