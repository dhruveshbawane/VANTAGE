"""Translate the small part of KQL that the VANTAGE rules use, so that tests run the real rule text.

Supported: field: value, field: ("a" or "b"), and, or, not, parentheses, "quoted" values and * wildcards.
Anything else raises ValueError instead of being guessed.
"""
import fnmatch
import re

TOKEN = re.compile(r'\s*(?:(?P<paren>[()])|(?P<field>[A-Za-z_@][\w.@-]*)\s*:|"(?P<quoted>[^"]*)"|(?P<bare>[^\s():"]+))')

def parse(text):
    tokens, at = [], 0
    text = text.rstrip()
    while at < len(text):
        match = TOKEN.match(text, at)
        if not match:
            raise ValueError(f"unsupported KQL at position {at}")
        kind = match.lastgroup
        value = match[kind]
        if kind == "bare" and value.lower() in ("and", "or", "not"):
            kind = value = value.lower()
        tokens.append((kind, value))
        at = match.end()
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else (None, None)

    def take(expected=None):
        nonlocal position
        token = peek()
        if token[0] is None or (expected and token != expected):
            raise ValueError(f"unexpected KQL token {token[1]!r}")
        position += 1
        return token

    def chain(kind, operand):
        parts = [operand()]
        while peek()[0] == kind:
            take()
            parts.append(operand())
        return parts[0] if len(parts) == 1 else (kind, parts)

    def expression(field=None):
        return chain("or", lambda: chain("and", lambda: unary(field)))

    def unary(field):
        kind, value = take()
        if kind == "not":
            return ("not", unary(field))
        if (kind, value) == ("paren", "("):
            inner = expression(field)
            take(("paren", ")"))
            return inner
        if kind == "field" and field is None:
            return unary(value)
        if kind in ("quoted", "bare") and field:
            return ("match", field, value, kind == "bare" and "*" in value)
        raise ValueError(f"unexpected KQL token {value!r}")

    tree = expression()
    if position != len(tokens):
        raise ValueError(f"unexpected KQL token {peek()[1]!r}")
    return tree

def to_dsl(tree):
    """Elasticsearch query for a parsed expression."""
    kind = tree[0]
    if kind == "match":
        _, field, value, wildcard = tree
        if wildcard:
            return {"exists": {"field": field}} if value == "*" else {"wildcard": {field: {"value": value}}}
        return {"match_phrase": {field: value}}
    if kind == "not":
        return {"bool": {"must_not": [to_dsl(tree[1])]}}
    if kind == "and":
        return {"bool": {"filter": [to_dsl(t) for t in tree[1]]}}
    return {"bool": {"should": [to_dsl(t) for t in tree[1]], "minimum_should_match": 1}}

def get(source, path):
    """Read a dotted field from a document that may mix nested objects and dotted keys."""
    if not isinstance(source, dict):
        return None
    if path in source:
        return source[path]
    for cut in (i for i, c in enumerate(path) if c == "."):
        found = get(source.get(path[:cut]), path[cut + 1:])
        if found is not None:
            return found
    return None

def matches(tree, document):
    """Evaluate a parsed expression against one document, treating every field except message as a keyword."""
    kind = tree[0]
    if kind == "match":
        _, field, value, wildcard = tree
        found = get(document, field)
        found = [str(v) for v in (found if isinstance(found, list) else [found]) if v is not None]
        if wildcard:
            return any(fnmatch.fnmatchcase(v, value.replace("[", "[[]")) for v in found)
        return any(value.lower() in v.lower() if field == "message" else v == value for v in found)
    if kind == "not":
        return not matches(tree[1], document)
    return (all if kind == "and" else any)(matches(t, document) for t in tree[1])
