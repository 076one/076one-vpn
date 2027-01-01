#!/usr/bin/env python3
"""Rebuilds release/sources.json for 076one: public V2Ray/Xray config sources on GitHub, ranked by stars.
A source is kept when its file answers, holds >= 20 vless/vmess/trojan/ss/hysteria2 links, is <= 5 MB and its
repository was updated in the last 14 days. Top 30 by stars (at most 2 files per repository). Ticked by default:
the 9 most-starred sources of <= 500 KB. Each source also gets "protocols" (vless / ss / hy2 / vmess / trojan link
counts; http/https/socks proxy lines are ignored) and "tls" (vless/trojan links with TLS or Reality), which the app
(v1.8.29+) shows and ranks by. Runs daily in GitHub Actions (GITHUB_TOKEN) or by hand."""
import base64, datetime, json, os, re, sys, urllib.request

TOKEN = os.environ.get('GITHUB_TOKEN', '')
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'release', 'sources.json')
LINK = re.compile(r'^(vless|vmess|trojan|ss|hysteria2|hy2)://', re.M | re.I)
QUERIES = ['v2ray config subscription', 'vless configs', 'v2ray collector', 'free v2ray sub',
           'telegram configs collector', 'vpn configs subscription']
NOW = datetime.datetime.now(datetime.timezone.utc)

def http(url, api=False, limit=6_000_000):
    h = {'User-Agent': '076one-sources'}
    if api:
        h['Accept'] = 'application/vnd.github+json'
        if TOKEN: h['Authorization'] = 'Bearer ' + TOKEN
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=40) as r:
        return r.read(limit)

def api(path):
    return json.loads(http('https://api.github.com' + path, api=True))

def text(data):
    t = data.decode('utf-8', 'ignore')
    if not LINK.search(t):
        try: t = base64.b64decode(re.sub(r'\s', '', t) + '===').decode('utf-8', 'ignore')
        except Exception: return ''
    return t

def count(data):
    return len(LINK.findall(text(data)))

PROTO = {'vless': 'vless', 'vmess': 'vmess', 'trojan': 'trojan', 'ss': 'ss', 'hysteria2': 'hy2', 'hy2': 'hy2'}
SEC = re.compile(r'[?&]security=([a-z]+)', re.I)

def protocols(data):
    """per-protocol link counts (vless, ss, hy2, vmess, trojan; http/https/socks proxy lines are ignored) and tls =
    vless/trojan links with security=tls or reality (trojan without a security parameter is TLS by default)."""
    c = {'vless': 0, 'ss': 0, 'hy2': 0, 'vmess': 0, 'trojan': 0}
    tls = 0
    for line in text(data).splitlines():
        m = LINK.match(line.strip())
        if not m: continue
        k = PROTO[m.group(1).lower()]
        c[k] += 1
        if k in ('vless', 'trojan'):
            sm = SEC.search(line.split('#', 1)[0])
            sec = sm.group(1).lower() if sm else ('tls' if k == 'trojan' else 'none')
            if sec in ('tls', 'reality'): tls += 1
    return c, tls

def check(repo, br, path):
    raw = f'https://raw.githubusercontent.com/{repo}/{br}/{path}'
    try: d = http(raw)
    except Exception: return None
    if len(d) > 5_000_000: return None
    n = count(d)
    if n < 20: return None
    pc, tls = protocols(d)
    return {'protocols': pc, 'tls': tls, 'raw': raw, 'mirror': f'https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}', 'bytes': len(d), 'configs': n, 'path': path}

def pick_file(repo, br):
    try: tree = api(f'/repos/{repo}/git/trees/{br}?recursive=1').get('tree', [])
    except Exception: return None
    files = [t['path'] for t in tree if t['type'] == 'blob' and 2000 < t.get('size', 0) < 1_500_000
             and not re.search(r'\.(py|js|go|md|ya?ml|json|html?|png|jpe?g|java|sh|lock|toml|ts|css|csv)$', t['path'], re.I)
             and not re.search(r'(archive|backup|history|old)/', t['path'], re.I)
             and re.search(r'(sub|all|mix|merge|vless|config|v2ray|base64|normal)', t['path'], re.I)]
    files.sort(key=lambda p: (0 if re.search(r'(mix|all|merge|sub)', p, re.I) else 1, p.count('/'), len(p)))
    for f in files[:4]:
        r = check(repo, br, f)
        if r: return r
    return None

def main():
    cand = {}
    for line in open(os.path.join(HERE, 'candidates.txt')):
        line = line.strip()
        if not line or line.startswith('#'): continue
        repo, br, path = line.split('|')
        cand.setdefault(repo, []).append((br, path))
    since = (NOW - datetime.timedelta(days=7)).strftime('%Y-%m-%d')
    found = {}
    for q in QUERIES:
        try:
            for it in api('/search/repositories?sort=stars&per_page=30&q=' + urllib.request.quote(f'{q} pushed:>{since}'))['items']:
                found[it['full_name']] = it
        except Exception as e: print('search failed', q, e, file=sys.stderr)
    meta = {}
    for repo in list(cand) + sorted((r for r in found if r not in cand), key=lambda r: -found[r]['stargazers_count'])[:25]:
        try: m = found.get(repo) or api('/repos/' + repo)
        except Exception as e: print('repo failed', repo, e, file=sys.stderr); continue
        pushed = datetime.datetime.fromisoformat(m['pushed_at'].replace('Z', '+00:00'))
        if m.get('archived') or (NOW - pushed).days > 14: continue
        meta[repo] = (m['stargazers_count'], m['pushed_at'], m['default_branch'])
    rows = []
    for repo, (stars, pushed, br) in meta.items():
        got = []
        if repo in cand:
            for b, p in cand[repo]:
                r = check(repo, b, p)
                if r: got.append(r)
        else:
            r = pick_file(repo, br)
            if r: got.append(r)
        for r in got[:2]:
            r.update(repo=repo, stars=stars, pushed=pushed)
            rows.append(r)
    rows.sort(key=lambda r: (-r['stars'], r['bytes']))
    rows = rows[:30]
    per = {}
    for r in rows: per[r['repo']] = per.get(r['repo'], 0) + 1
    on = 0
    out = []
    owners = {}
    for r in rows: owners.setdefault(r['repo'].split('/')[0], set()).add(r['repo'])
    for r in rows:
        owner = r['repo'].split('/')[0]
        if len(owners[owner]) > 1: owner = r['repo']
        if per[r['repo']] > 1:
            parts = r['path'].split('/')
            label = parts[-1] if parts[-1].lower() not in ('configs.txt', 'all.txt', 'sub.txt') else parts[-2] if len(parts) > 1 else parts[-1]
            name = owner + '/' + re.sub(r'\.txt$', '', label)
        else:
            name = owner
        kb = r['bytes'] / 1024
        size = f'{kb / 1024:.1f} MB' if kb >= 1024 else f'{max(1, round(kb))} KB'
        default = r['bytes'] <= 500 * 1024 and on < 9
        if default: on += 1
        out.append({'name': name, 'repo': r['repo'], 'stars': r['stars'], 'pushed': r['pushed'], 'size': size,
                    'bytes': r['bytes'], 'configs': r['configs'], 'protocols': r['protocols'], 'tls': r['tls'],
                    'raw': r['raw'], 'mirror': r['mirror'],
                    'max': min(r['configs'], 500), 'on': default})
    if len(out) < 10:
        print('only', len(out), 'sources; keeping the old file', file=sys.stderr); sys.exit(1)
    doc = {'version': 1, 'updated': NOW.strftime('%Y-%m-%dT%H:%M:%SZ'), 'sources': out}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(doc, open(OUT, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    print(len(out), 'sources written')

if __name__ == '__main__':
    main()
