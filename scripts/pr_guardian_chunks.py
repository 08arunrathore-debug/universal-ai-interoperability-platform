"""Bounded unified-diff partitioning with preserved old/new line coordinates."""
import re

MAX_PATCH = 96000
MAX_TOTAL_PATCH = 192000
CHUNK_BYTES = 6000
MAX_CHUNKS = 24
_HEADER = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*")


class PatchError(ValueError):
    pass


def _header(old,new,lines):
    old_count=sum(line[0] in " -" for line in lines)
    new_count=sum(line[0] in " +" for line in lines)
    return f"@@ -{old},{old_count} +{new},{new_count} @@"


def _finish_hunk(lines,start,limit):
    """Split one hunk only at whole lines; regenerate exact coordinates."""
    old,new=start
    result=[]; group=[]; group_start=(old,new); size=0
    for index,line in enumerate(lines):
        width=len(line.encode("utf-8"))+1
        if index+1<len(lines) and lines[index+1].startswith("\\"):
            width+=len(lines[index+1].encode("utf-8"))+1
        if width>limit-80:
            raise PatchError("single diff line exceeds chunk budget")
        if group and not line.startswith("\\") and size+width>limit-80:
            result.append(_header(*group_start,group)+"\n"+"\n".join(group))
            group=[]; group_start=(old,new); size=0
        group.append(line); size+=len(line.encode("utf-8"))+1
        old+=line[0] in " -"
        new+=line[0] in " +"
    if group:
        result.append(_header(*group_start,group)+"\n"+"\n".join(group))
    return result


def split_patch(patch,*,limit=CHUNK_BYTES):
    """Validate hunk inventories, then partition without dropping any diff lines.

    Preserve no-newline markers, hunk coordinates and context. A malformed,
    missing or excessively large patch must not receive automated approval.
    """
    if not isinstance(patch,str) or not patch or len(patch.encode("utf-8"))>MAX_PATCH:
        raise PatchError("patch unavailable or exceeds file budget")
    if type(limit) is not int or not 256<=limit<=CHUNK_BYTES:
        raise PatchError("invalid chunk bound")
    hunks=[]; current=[]; header=None
    for line in patch.split("\n"):
        match=_HEADER.fullmatch(line)
        if match:
            if header is not None:
                hunks.append((header,current))
            header=tuple(int(v) if v is not None else 1 for v in match.groups())
            current=[]
        elif header is not None and (line.startswith((" ","+","-")) or line==r"\ No newline at end of file"):
            current.append(line)
        else:
            raise PatchError("invalid unified diff line")
    if header is None:
        raise PatchError("no diff hunk")
    hunks.append((header,current))
    chunks=[]
    for (old,old_count,new,new_count),lines in hunks:
        if (not lines or sum(line[0] in " -" for line in lines)!=old_count or
                sum(line[0] in " +" for line in lines)!=new_count):
            raise PatchError("hunk counts do not match")
        chunks.extend(_finish_hunk(lines,(old,new),limit))
    # Pack adjacent small hunks without changing their coordinates.
    packed=[]
    for chunk in chunks:
        if packed and len((packed[-1]+"\n"+chunk).encode("utf-8"))<=limit:
            packed[-1]+="\n"+chunk
        else:
            packed.append(chunk)
    if len(packed)>MAX_CHUNKS:
        raise PatchError("file exceeds chunk inventory budget")
    return packed


def plan_reviews(files):
    total=0; plan=[]
    for f in files:
        total+=len(f["patch"].encode("utf-8"))
        if total>MAX_TOTAL_PATCH:
            raise PatchError("PR exceeds total patch budget")
        chunks=split_patch(f["patch"])
        for index,chunk in enumerate(chunks,1):
            plan.append({**f,"patch":chunk,"chunk_index":index,"chunk_total":len(chunks)})
        if len(plan)>MAX_CHUNKS:
            raise PatchError("PR exceeds total chunk budget")
    return plan
