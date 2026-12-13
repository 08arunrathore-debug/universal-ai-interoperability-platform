"""Trusted patch coordinates for structured AI findings.

Model output selects an identifier, not a copied snippet. Only actual
added/deleted nonblank lines can be cited. Context is visible but cannot
authorize a finding on its own. Never execute patch content.
"""
import re


def patch_inventory(patch):
    rows=[]; anchors={}; old=new=None
    for line in patch.split("\n"):
        if line.startswith("@@"):
            match=re.fullmatch(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@.*",line)
            if not match:
                raise ValueError("invalid hunk")
            old,new=map(int,match.groups())
            rows.append({"kind":"hunk","text":line})
            continue
        if old is None or not line:
            raise ValueError("invalid diff line")
        if line==r"\ No newline at end of file":
            rows.append({"kind":"marker","text":line})
            continue
        kind=line[0]
        if kind not in " +-":
            raise ValueError("invalid diff line")
        row={"kind":{" ":"context","+":"added","-":"removed"}[kind],
             "text":line[1:]}
        if kind!=" " and line[1:].strip():
            anchor="L"+str(len(anchors)+1)
            location=("old:"+str(old)) if kind=="-" else ("new:"+str(new))
            anchors[anchor]=location
            row["id"]=anchor
        rows.append(row)
        old+=kind!="+"; new+=kind!="-"
    return rows,anchors


def render_inventory(rows):
    """Compact line-oriented representation keeps small diffs within context."""
    signs={"added":"+","removed":"-","context":" "}
    lines=[]
    for row in rows:
        kind=row["kind"]
        if kind in signs:
            lines.append(row.get("id","")+" "+signs[kind]+row["text"])
        else:
            lines.append(row["text"])
    return "\n".join(lines)
