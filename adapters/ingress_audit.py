"""Daily-only checks of declared bindings. Never return live IDs, rules, credentials or origins.

A name is not an identity: join references by ID within this read. This cannot prove token
custody or continuity across reads. No state backend, token issuance or sweep is involved.
"""
from datetime import datetime, timezone
from hashlib import sha256
from time import monotonic
from uuid import UUID


# Reviewed projection of the three current roots, not a general HCL parser. A root change
# requires reviewing its projection. Fleet rows and ports remain inputs, not snapshots.
ROOTS = {
    'versa': 'cc075afb4734465487cd074393d6b9ef251ad9ca767c911b87c899f22b4f66ec',
    'rent': 'c9da29814c1d3e137a8bea2f0cb712df8e3cda27816df836176445394fec881f',
    'fleet': '2af1625731e2caf8c3dc54918deeb5fb34fe234356672977e2027e858bc68553',
}


def expected(root, fleet):
    for name, digest in ROOTS.items():
        source = root / f'providers/dev-{name}-cloudflare/main.tf'
        inputs = {p.name for p in source.parent.iterdir() if p.name.endswith(('.tf', '.tf.json', '.tofu', '.tofu.json', '.tfvars', '.tfvars.json'))}
        if inputs != {'main.tf'} or source.is_symlink() or sha256(source.read_bytes()).hexdigest() != digest:
            raise ValueError('review the changed root')
    settings, rows = fleet.settings(root), fleet.rows(root)
    zone = settings['zone']
    apps, routes = {}, {}
    grants = {'versa-ssh': {'muse'}, 'versa-base': None, 'windows-rent-ssh': {'windows-rent-ssh'}}

    def entrance(tunnel, label, app, policy, origin):
        host = f'{label}.{zone}'
        if host in apps:
            raise ValueError('duplicate entrance')
        apps[host] = (app, policy, tunnel)
        routes.setdefault(tunnel, []).append((host, '', origin))

    entrance('versa', 'versa-ssh', 'versa-ssh', 'versa-ssh', 'ssh://127.0.0.1:22')
    entrance('versa', 'ssh-relay', 'versa-ssh-relay', 'versa-ssh', 'http://127.0.0.1:2280')
    entrance('versa', 'versa-base', 'versa-base', 'versa-base', 'http://127.0.0.1:7824')
    entrance('versa', 'rent-oci', 'rent-oci', 'versa-ssh', 'ssh://rent.home.arpa:2224')
    entrance('versa', 'rent-sandbox', 'rent-sandbox', 'versa-ssh', 'ssh://rent.home.arpa:2223')
    entrance('windows-rent-ssh', 'rent', 'windows-rent-ssh', 'windows-rent-ssh', 'ssh://127.0.0.1:2222')
    if rows:
        grants['fleet'] = {'fleet-' + row['id'] for row in rows}
    for row in rows:
        for word in row['entrances']:
            label = fleet.label(row['id'], word)
            port = settings['origins'][word][row['os']]
            entrance('fleet-' + row['id'], label, 'fleet-' + label, 'fleet', f'{word}://127.0.0.1:{port}')
    for rules in routes.values():
        rules.append(('', '', 'http_status:404'))
    return apps, grants, routes


def text(value):
    return isinstance(value, str) and bool(value.strip())


def indexed(rows):
    result, seen = {}, set()
    for row in rows:
        if not isinstance(row, dict) or not text(row.get('id')) or not text(row.get('name')) or row['id'] in seen:
            raise ValueError('invalid inventory')
        seen.add(row['id'])
        result.setdefault(row['name'], []).append(row)
    return result


def check(reader, root, api, coordinates, token, inventories, receipt, *, clock=monotonic):
    red, unknown = set(), set()
    deadline = clock() + 120

    def get(method, path, credential, body):
        # Stop starting requests after the daily budget, including pagination. The client also
        # bounds each in-flight request. Preserve observations from completed inventories.
        if clock() >= deadline:
            unknown.add('budget')
            raise TimeoutError
        return api('GET', path, credential, None)

    expiry, outside = {}, {}
    now = datetime.now(timezone.utc)

    def finish():
        status = 'RED' if red else 'UNKNOWN' if unknown else 'GREEN'
        return {'status': status, 'differences': sorted(red), 'unknown': sorted(unknown),
                'expires_utc': expiry, 'effect': 'NONE',
                'outside_managed_counts': outside, 'credential_continuity': 'UNKNOWN',
                'not_verified': ['credential generation and custody', 'email membership', 'configured lifetimes',
                                 'end-to-end reachability']}

    try:
        apps, grants, routes = expected(root, reader.fleet_module())
        if set(apps) != set(receipt['declared']['names']):
            raise ValueError('incomplete projection')
    except (ValueError, OSError, KeyError, TypeError):
        unknown.add('declaration')
        return finish()

    def listing(scope, endpoint):
        try:
            rows = reader.inventory(scope, '/accounts/{account}/' + endpoint, coordinates, token, get)
            if scope == 'tunnels':
                rows = [row for row in rows if not row.get('deleted_at')]
            return indexed(rows)
        except reader.IngressError as exc:
            unknown.add(scope + ':' + exc.reason)
        except Exception:
            unknown.add(scope + ':unreadable')
        return None

    def find(index, name, scope):
        if index is None:
            return None
        matches = index.get(name, [])
        if len(matches) != 1:
            (unknown if matches else red).add(scope + ':' + name)
            return None
        return matches[0]

    policies = listing('policies', 'access/policies')
    tokens = listing('service_tokens', 'access/service_tokens')
    tunnels = listing('tunnels', 'cfd_tunnel')
    declared_tokens = set().union(*(members for members in grants.values() if members))
    for kind, index, managed in (('policies', policies, grants), ('service_tokens', tokens, declared_tokens),
                                 ('tunnels', tunnels, routes)):
        if index is not None:
            extra = set(index) - set(managed)
            outside[kind] = sum(len(index[key]) for key in extra)
            if any(key.startswith('fleet-') or key == 'fleet' for key in extra):
                unknown.add(kind + ':unclaimed_fleet_name')
    checked = {}
    for policy_name, members in grants.items():
        policy = find(policies, policy_name, 'policy')
        checked[policy_name] = policy
        wanted = set()
        for name in sorted(members or ()):
            item = find(tokens, name, 'token')
            if item is None:
                continue
            wanted.add(item['id'])
            try:
                end = datetime.fromisoformat(item['expires_at'].replace('Z', '+00:00'))
                if end.tzinfo is None:
                    raise ValueError('missing offset')
                expiry[name] = end.astimezone(timezone.utc).isoformat()
                if end <= now:
                    red.add('expired:' + name)
            except (KeyError, AttributeError, ValueError, TypeError, OverflowError):
                unknown.add('expiry:' + name)
        if policy is None:
            continue
        tag = 'grant:' + policy_name
        rules = policy.get('include')
        if not text(policy.get('decision')):
            unknown.add(tag + ':decision')
        elif policy['decision'] != ('allow' if members is None else 'non_identity'):
            red.add(tag)
        if any(policy.get(k) for k in ('exclude', 'require')):
            red.add(tag)
        if not isinstance(rules, list):
            unknown.add(tag)
            continue
        if members is None:
            if not rules or any(not isinstance(r, dict) or set(r) != {'email'} or not isinstance(r['email'], dict)
                                or not text(r['email'].get('email')) for r in rules):
                red.add(tag)
            continue
        actual = set()
        for rule in rules:
            if not isinstance(rule, dict) or not rule:
                unknown.add(tag)
                continue
            if set(rule) != {'service_token'}:
                red.add(tag)
                continue
            entry = rule['service_token']
            if not isinstance(entry, dict) or not text(entry.get('token_id')):
                unknown.add(tag)
                continue
            actual.add(entry['token_id'])
        if (len(rules) != len(members) or (tag not in unknown and not wanted <= actual)
                or (len(wanted) == len(members) and not actual <= wanted)):
            red.add(tag)

    by_host = {}
    for row in inventories['access_apps']:
        if row['type'] == 'self_hosted':
            host = reader.normalized(row['domain'].split('/', 1)[0])
            by_host.setdefault(host, []).append(row)
    for host, (name, grant, _) in apps.items():
        matches = by_host.get(host, [])
        tag = 'application:' + host
        if len(matches) != 1:
            red.add(tag)
            continue
        app = matches[0]
        if not text(app.get('name')):
            unknown.add(tag)
        elif app['name'] != name:
            red.add(tag)
        if reader.normalized(app['domain']) != host:
            red.add(tag)
        destinations = app.get('destinations')
        if destinations is not None:
            if not isinstance(destinations, list) or any(not isinstance(d, dict) or not text(d.get('uri')) for d in destinations):
                unknown.add(tag)
            elif any(reader.normalized(d['uri']) != host or d.get('type') != 'public' for d in destinations):
                red.add(tag)
        refs = app.get('policies')
        if not isinstance(refs, list) or any(not isinstance(r, dict) or not text(r.get('id')) for r in refs):
            unknown.add(tag)
        elif len(refs) != 1 or (checked[grant] and refs[0]['id'] != checked[grant]['id']):
            red.add(tag)

    for name, expected_rules in routes.items():
        tunnel = find(tunnels, name, 'tunnel')
        if tunnel is None:
            continue
        try:
            uid = str(UUID(tunnel['id']))
        except ValueError:
            unknown.add('tunnel_id:' + name)
            continue
        for host, _, _ in expected_rules[:-1]:
            records = [r for r in inventories['dns'] if reader.normalized(r['name']) == host and r['type'] == 'CNAME']
            if len(records) != 1 or reader.normalized(records[0]['content']) != uid + reader.TUNNEL_SUFFIX:
                red.add('dns:' + host)
            elif 'proxied' not in records[0]:
                unknown.add('proxy:' + host)
            elif records[0]['proxied'] is not True:
                red.add('proxy:' + host)
        try:
            path = '/accounts/{account}/cfd_tunnel/'.format(**coordinates) + uid + '/configurations'
            code, reply = get('GET', path, token, None)
            if code != 200 or reply['success'] is not True:
                unknown.add('ingress:' + name + ':' + reader.HTTP_REASONS.get(code, 'response'))
                continue
            if reply['result'].get('tunnel_id', uid) != uid:
                raise ValueError('wrong tunnel')
            rules = reply['result']['config']['ingress']
            if not isinstance(rules, list) or not all(text(r.get('service')) for r in rules):
                raise ValueError('invalid ingress')
            actual_rules = [(reader.normalized(r.get('hostname')), r.get('path') or '', r['service']) for r in rules]
            if actual_rules != expected_rules:
                red.add('ingress:' + name)
            elif name == 'versa':
                http_host = expected_rules[2][0]
                http = by_host.get(http_host, [])
                aud = http[0].get('aud') if len(http) == 1 else None
                access = (rules[2].get('originRequest') or {}).get('access')
                if not isinstance(access, dict) or not text(aud):
                    unknown.add('jwt:' + http_host)
                elif (access.get('required') is not True or access.get('teamName') != 'roccho'
                      or access.get('audTag') != [aud]):
                    red.add('jwt:' + http_host)
        except Exception:
            unknown.add('ingress:' + name + ':unreadable')
    return finish()
