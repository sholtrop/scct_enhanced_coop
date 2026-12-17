import re,collections
def tspk(t):
    t=t.strip()
    m=re.match(r"^-\s*([^\-\s][^\-]{0,24}?)\s*-",t) or re.match(r"^([A-Z][A-Za-z0-9_.']*(?: [A-Z][A-Z0-9_.']*)*)(?:\s+-(?!-)|\s*:)",t)
    return m.group(1).strip().lower()[:5] if m else None
def sspk(s):
    m=re.search(r'_(\d\d)([A-Za-z]+)$', s.split('.')[-1]); return m.group(2).lower() if m else None
def consistent(lines):
    f=collections.defaultdict(set)
    for s,t in lines:
        if t.strip()=='(null)': continue
        f[sspk(s)].add(tspk(t))
    return all(len(v)==1 for v in f.values()), {k:v for k,v in f.items() if len(v)>1}
