#!/usr/bin/env python3
"""A fake `gh` for scripts/test-release-scripts.sh: the few `gh api` and `gh release` calls the release scripts make,
against a JSON state file (FAKE_GH_STATE). Every call is appended to state["calls"]. Knobs in state["knobs"]:
tamper_digest / tamper_size / drop_asset / extra_asset (an asset name), no_digest (bool)."""
import base64, hashlib, json, os, subprocess, sys
from urllib.parse import urlsplit, parse_qs

STATE = os.environ["FAKE_GH_STATE"]


def load():
    with open(STATE) as f:
        return json.load(f)


def save(s):
    with open(STATE, "w") as f:
        json.dump(s, f, indent=1)


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def emit(obj, jq):
    text = json.dumps(obj)
    if jq:
        r = subprocess.run(["jq", "-r", jq], input=text, capture_output=True, text=True)
        if r.returncode:
            die("fake gh: jq failed: " + r.stderr)
        sys.stdout.write(r.stdout)
    else:
        print(text)


def field_value(raw, typed):
    if typed and raw.startswith("@"):
        with open(raw[1:]) as f:
            return f.read()
    if typed and raw in ("true", "false"):
        return raw == "true"
    return raw


def api(s, args):
    method, path, fields, jq = "GET", None, {}, None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-X":
            method = args[i + 1]; i += 2; continue
        if a in ("-f", "-F"):
            k, v = args[i + 1].split("=", 1)
            fields[k] = field_value(v, a == "-F"); i += 2; continue
        if a == "--jq":
            jq = args[i + 1]; i += 2; continue
        if path is None:
            path = a; i += 1; continue
        die("fake gh: unexpected api argument " + a)
    if fields and method == "GET":
        method = "POST"  # as gh does
    s["calls"].append({"api": method, "path": path, "fields": fields})
    u = urlsplit(path)
    parts = u.path.split("/")
    q = parse_qs(u.query)
    repo = "/".join(parts[1:3])
    rest = parts[3:]
    if repo != s["repo"]:
        save(s); die("fake gh: HTTP 404 (repo %s)" % repo)

    def ref_obj(ref):
        return {"ref": ref, "object": {"sha": s["refs"][ref], "type": "commit"}}

    if method == "GET" and len(rest) == 3 and rest[0] == "commits" and rest[2] == "pulls":
        save(s); return emit(s["commit_pulls"].get(rest[1], []), jq)
    if rest[:2] == ["git", "ref"] and method == "GET":
        ref = "refs/" + "/".join(rest[2:])
        save(s)
        if ref not in s["refs"]:
            die("gh: Not Found (HTTP 404)")
        return emit(ref_obj(ref), jq)
    if rest == ["git", "refs"] and method == "POST":
        ref = fields["ref"]
        if ref in s["refs"]:
            save(s); die("gh: Reference already exists (HTTP 422)")
        s["refs"][ref] = fields["sha"]; save(s); return emit(ref_obj(ref), jq)
    if rest[:2] == ["git", "refs"] and method == "PATCH":
        ref = "refs/" + "/".join(rest[2:])
        if ref not in s["refs"]:
            save(s); die("gh: Reference does not exist (HTTP 422)")
        if fields.get("force") is not True:
            save(s); die("fake gh: a reset needs force=true")
        s["refs"][ref] = fields["sha"]; save(s); return emit(ref_obj(ref), jq)
    if rest[:1] == ["contents"] and method == "PUT":
        branch = "refs/heads/" + fields["branch"]
        if branch not in s["refs"]:
            save(s); die("gh: Branch not found (HTTP 404)")
        s["contents"].append({"path": "/".join(rest[1:]), "branch": fields["branch"], "message": fields["message"],
                              "sha": fields["sha"], "content": base64.b64decode(fields["content"]).decode()})
        s["refs"][branch] = "c%039d" % len(s["contents"])
        save(s); return emit({"commit": {"sha": s["refs"][branch]}}, jq)
    if rest == ["pulls"] and method == "GET":
        owner_branch = q.get("head", [""])[0]
        hits = [p for p in s["pulls"] if p["state"] == q.get("state", ["open"])[0]
                and s["repo"].split("/")[0] + ":" + p["head"] == owner_branch and p["base"] == q.get("base", ["main"])[0]]
        save(s); return emit(hits, jq)
    if rest == ["pulls"] and method == "POST":
        n = max([p["number"] for p in s["pulls"]] + [0]) + 1
        p = {"number": n, "state": "open", "title": fields["title"], "body": fields["body"], "head": fields["head"],
             "base": fields["base"], "html_url": "https://github.com/%s/pull/%d" % (repo, n)}
        s["pulls"].append(p); save(s); return emit(p, jq)
    if len(rest) == 2 and rest[0] == "pulls" and method == "PATCH":
        for p in s["pulls"]:
            if p["number"] == int(rest[1]):
                p.update({k: v for k, v in fields.items() if k in ("title", "body")}); save(s); return emit(p, jq)
        save(s); die("gh: Not Found (HTTP 404)")
    if rest[:1] == ["releases"] and method == "GET":
        rel = next((r for r in s["releases"] if str(r["id"]) == rest[1]), None)
        save(s)
        if rel is None:
            die("gh: Not Found (HTTP 404)")
        if len(rest) == 2:
            return emit({"id": rel["id"], "draft": rel["draft"], "tag_name": rel["tag"]}, jq)
        if rest[2] == "assets":
            return emit(rel["assets"], jq)
    save(s); die("fake gh: unhandled api %s %s" % (method, path))


def release(s, args):
    sub, tag = args[0], args[1]
    opts = args[2:]
    if "--repo" not in opts or opts[opts.index("--repo") + 1] != s["repo"]:
        die("fake gh: release without --repo " + s["repo"])
    s["calls"].append({"release": sub, "tag": tag, "args": opts})
    rel = next((r for r in s["releases"] if r["tag"] == tag), None)
    if sub == "view":
        save(s)
        if rel is None:
            die("release not found")
        fields = opts[opts.index("--json") + 1].split(",")
        view = {"isDraft": rel["draft"], "databaseId": rel["id"], "url": "https://github.com/%s/releases/tag/%s" % (s["repo"], tag)}
        jq = opts[opts.index("--jq") + 1] if "--jq" in opts else None
        return emit({k: view[k] for k in fields}, jq)
    if sub == "delete":
        if rel is None:
            save(s); die("release not found")
        s["releases"].remove(rel); save(s); return
    if sub == "create":
        if rel is not None:
            save(s); die("a release for %s already exists" % tag)
        if "refs/tags/" + tag not in s["refs"] and "--verify-tag" in opts:
            save(s); die("tag %s doesn't exist" % tag)
        k = s.get("knobs", {})
        files, notes, i = [], None, 0
        flags = {"draft": False, "prerelease": False}
        while i < len(opts):
            o = opts[i]
            if o in ("--repo", "--title", "--notes", "--notes-file"):
                if o == "--notes-file":
                    with open(opts[i + 1]) as f:
                        notes = f.read()
                if o == "--notes":
                    notes = opts[i + 1]
                i += 2; continue
            if o in ("--draft", "--prerelease", "--verify-tag"):
                flags[o[2:].replace("-", "_")] = True; i += 1; continue
            files.append(o); i += 1
        assets = []
        for f in files:
            name = os.path.basename(f)
            if name == k.get("drop_asset"):
                continue
            data = open(f, "rb").read()
            a = {"name": name, "size": len(data) + (1 if name == k.get("tamper_size") else 0),
                 "digest": "sha256:" + hashlib.sha256(data + (b"x" if name == k.get("tamper_digest") else b"")).hexdigest()}
            if k.get("no_digest"):
                a["digest"] = None
            assets.append(a)
        if k.get("extra_asset"):
            assets.append({"name": k["extra_asset"], "size": 1, "digest": None})
        s["next_id"] = s.get("next_id", 100) + 1
        s["releases"].append({"id": s["next_id"], "tag": tag, "draft": flags["draft"], "prerelease": flags["prerelease"],
                              "latest": False, "notes": notes, "assets": assets})
        save(s); return
    if sub == "edit":
        if rel is None:
            save(s); die("release not found")
        for o in opts:
            if o == "--draft=false":
                rel["draft"] = False
            elif o == "--prerelease":
                rel["prerelease"] = True
            elif o == "--latest":
                rel["latest"] = True
        save(s); return
    save(s); die("fake gh: unhandled release " + sub)


def main():
    s = load()
    args = sys.argv[1:]
    if not args:
        die("fake gh: no command")
    if args[0] == "api":
        return api(s, args[1:])
    if args[0] == "release":
        return release(s, args[1:])
    die("fake gh: unhandled " + args[0])


main()
