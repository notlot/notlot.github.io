#!/usr/bin/env python3
"""Make a shareable Kodi build zip from a personal one.

Strips accounts/logins, caches, logs and the wizard's own files, optionally refreshes
add-ons from an up-to-date Kodi install, then verifies that no login value from the
input zip survives anywhere in the output (every file, byte for byte).

Logins are meant to travel separately, via the wizard's Save Data export/import.

Example (the CAMfuse3 1.1 refresh):

    python tools/clean_build.py camfuze3_1.0.zip camfuze3_1.1.zip \
        --addons-from C:/KodiTest/21/portable_data/addons \
        --add-zip script.module.go-1.0.5.1.zip \
        --remove-addon plugin.video.fenlight

Exit code is non-zero if verification finds anything, and the output is then deleted.
"""
import argparse
import fnmatch
import io
import os
import re
import sqlite3
import sys
import tempfile
import time
import zipfile

WIZARD_ID = 'plugin.program.openwizard'

# Setting ids that hold accounts or logins; removed so Kodi falls back to the add-on's default.
SENSITIVE_ID = re.compile(
    r'(token|secret|refresh|passw|apikey|api_key|api\.key|client_?id|clientid|clientsecret|client_secret|'
    r'authvar|auth\.status|isauthed|session_?id|sessionid|account_?id|username|user_?name|'
    r'(^|[._])user($|[._])|_user$|expires|expiry|(^|\.)auth$|tmdb_api$|tmdb_read_token|fanart_client_key|'
    r'clientkey|client_key|cookie|pin$|parental_password)', re.I)

# Never sensitive even if the name matches (pure preferences).
SAFE_ID = re.compile(r'(color|font|sort|priority|limit|enable|notification|notify|notice|order|titles|display|show|'
                     r'hide|scrobble|indicator|widget|language|refer_link|autodelete|inspection|calendar|'
                     r'refreshcontainer|refresh_details|post\.play|^crefresh$|rate_after|engines|server_list)', re.I)

# Names like 'mdblist.api' hold a key, but 'meta.api' / 'browser.api' pick a source: decide by the value.
API_SUFFIX_ID = re.compile(r'(^|[._])api$', re.I)
KEY_LIKE_VALUE = re.compile(r'[A-Za-z0-9_-]{16,}')


def is_sensitive(sid, value):
    if SAFE_ID.search(sid):
        return False
    if SENSITIVE_ID.search(sid):
        return True
    return bool(API_SUFFIX_ID.search(sid) and KEY_LIKE_VALUE.fullmatch(value.strip()))

TRIVIAL = {'', 'true', 'false', '0', '1', '-1', 'none', 'null', 'empty_setting', 'kodi'}

DROP_PATTERNS = [
    # (glob on the path inside the zip, reason)
    ('*.log', 'log file'),
    ('*/__pycache__/*', 'compiled Python cache'),
    ('addons/packages/*', 'downloaded add-on packages'),
    ('addons/temp/*', 'temp'),
    ('userdata/Thumbnails/*', 'thumbnail cache'),
    ('userdata/addon_data/pvr.iptvsimple/*.cache*', 'IPTV playlist/EPG cache (may embed provider logins)'),
    ('userdata/addon_data/plugin.video.themoviedb.helper/database_*/*', 'TMDb Helper cache'),
    ('userdata/addon_data/plugin.video.themoviedb.helper/blur_*/*', 'TMDb Helper generated image cache'),
    ('userdata/addon_data/plugin.video.themoviedb.helper/crop_*/*', 'TMDb Helper generated image cache'),
    ('userdata/addon_data/plugin.video.themoviedb.helper/desaturate_*/*', 'TMDb Helper generated image cache'),
    ('userdata/addon_data/plugin.video.themoviedb.helper/colors_*/*', 'TMDb Helper generated image cache'),
    ('userdata/addon_data/*/*cache*.db', 'add-on cache database'),
    ('userdata/addon_data/*/databases/*cache*.db', 'add-on cache database'),
    ('addons/*/cache.db', 'add-on runtime cache'),
    ('userdata/addon_data/*/tokens_cache.json', 'token cache'),
    ('userdata/addon_data/*/*search_cache*', 'search cache'),
    ('userdata/addon_data/script.module.autocompletion/*', 'search autocompletion history'),
    ('userdata/addon_data/plugin.video.umbrella/metadata.db', 'Umbrella metadata cache (embeds the TMDb API key)'),
    ('userdata/Database/MyVideos*.db', 'video database: watch history, resume points, played stream URLs'),
    ('userdata/Database/MyMusic*.db', 'music database'),
    ('userdata/Database/Epg*.db', 'EPG database (rebuilt by the PVR add-on)'),
    ('userdata/Database/TV*.db', 'TV channel database (rebuilt by the PVR add-on)'),
    ('userdata/addon_data/' + WIZARD_ID + '/*', "wizard's own data (holds Save Data copies of logins)"),
    ('addons/' + WIZARD_ID + '/*', 'the wizard itself (skipped by build installs anyway)'),
]


def addon_version(addon_xml):
    m = re.search(r'<addon\b[^>]*?\sversion="([^"]+)"', addon_xml, re.S)
    return m.group(1) if m else None


def scrub_settings(xml_text):
    """Remove sensitive <setting> elements. Returns (new_text, removed {id: value})."""
    removed = {}

    def repl(m):
        sid = m.group(1)
        value = m.group(3) if m.group(3) is not None else ''
        if is_sensitive(sid, value):
            removed[sid] = value
            return ''
        return m.group(0)

    # <setting id="x" .../>  or  <setting id="x" ...>value</setting>, plus the line's leading indent/newline
    text = re.sub(r'[ \t]*<setting id="([^"]+)"([^>]*?)(?:/>|>([^<]*)</setting>)[ \t]*\r?\n?', repl, xml_text)
    return text, removed


def secrets_in_sqlite(data):
    """Values from key/value-ish SQLite settings tables whose key looks sensitive."""
    found = []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'x.db')
        with open(path, 'wb') as f:
            f.write(data)
        con = sqlite3.connect(path)
        try:
            for (table,) in con.execute("select name from sqlite_master where type='table'"):
                for row in con.execute('select * from "{0}"'.format(table)):
                    if len(row) >= 2 and is_sensitive(str(row[0]), str(row[-1])):
                        found.append(str(row[-1]))
        except sqlite3.DatabaseError:
            pass
        finally:
            con.close()
    return found


def forget_addons(data, addon_ids):
    """Return (database bytes, rows deleted) with every row naming one of addon_ids removed."""
    if not addon_ids:
        return data, 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'Addons.db')
        with open(path, 'wb') as f:
            f.write(data)
        con = sqlite3.connect(path)
        gone = 0
        marks = ','.join('?' * len(addon_ids))
        for (table,) in con.execute("select name from sqlite_master where type='table'").fetchall():
            columns = [c[1] for c in con.execute('pragma table_info("%s")' % table)]
            if 'addonID' in columns:
                gone += con.execute('delete from "%s" where addonID in (%s)' % (table, marks), addon_ids).rowcount
        con.commit()
        con.execute('vacuum')
        con.close()
        with open(path, 'rb') as f:
            return f.read(), gone


def addon_origins(path):
    """{addon id: repository id} from an Addons*.db (read from a copy; the file may be in use)."""
    if not path or not os.path.isfile(path):
        return {}
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, 'origins.db')
        with open(path, 'rb') as f, open(copy, 'wb') as g:
            g.write(f.read())
        con = sqlite3.connect(copy)
        origins = {}
        for addon, repo in con.execute('select distinct a.addonID, r.addonID from addonlinkrepo l '
                                       'join repo r on r.id = l.idRepo join addons a on a.id = l.idAddon'):
            origins.setdefault(addon, repo)
        for addon, origin in con.execute("select addonID, origin from installed where origin != ''"):
            origins[addon] = origin
        con.close()
        return origins


def register_addons(data, addon_ids, origins_db):
    """Return (database bytes, [(id, origin)]) with an enabled 'installed' row added for each missing add-on."""
    origins = addon_origins(origins_db)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'Addons.db')
        with open(path, 'wb') as f:
            f.write(data)
        con = sqlite3.connect(path)
        have = {a for (a,) in con.execute('select addonID from installed')}
        now = time.strftime('%Y-%m-%d %H:%M:%S')
        added = []
        for addon in addon_ids:
            if addon in have:
                continue
            origin = origins.get(addon, '')
            con.execute('insert into installed (addonID, enabled, installDate, origin, disabledReason) values (?, 1, ?, ?, 0)',
                        (addon, now, origin))
            added.append((addon, origin))
        con.commit()
        con.close()
        with open(path, 'rb') as f:
            return f.read(), added


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('input')
    ap.add_argument('output')
    ap.add_argument('--addons-from', help='a Kodi addons folder with up-to-date add-ons to take in place of older ones')
    ap.add_argument('--skip-addon', action='append', default=['inputstream.*', 'pvr.*', 'peripheral.*', 'audiodecoder.*',
                    'audioencoder.*', 'imagedecoder.*', 'vfs.*', 'visualization.*', 'screensaver.*.binary', 'game.*'],
                    help='glob of add-ons never taken from --addons-from (default: platform-specific binary add-ons)')
    ap.add_argument('--add-zip', action='append', default=[], help='add-on zip to add (e.g. a missing dependency)')
    ap.add_argument('--remove-addon', action='append', default=[], help='add-on id to remove with its data')
    ap.add_argument('--origins-db', help='an Addons*.db that knows which repository each add-on comes from '
                    '(default: the one next to --addons-from)')
    args = ap.parse_args()

    src = zipfile.ZipFile(args.input)
    out_files = {}   # path in zip -> bytes
    report = {'dropped': {}, 'scrubbed': {}, 'replaced': [], 'added': [], 'registered': [], 'removed_addons': args.remove_addon}
    secrets = set()

    def drop_reason(name):
        if '/' not in name:
            return 'top-level file (logs, SaveData.zip, ...)'
        parts = name.split('/')
        for addon in args.remove_addon:
            if (parts[0] == 'addons' and parts[1] == addon) or name.startswith('userdata/addon_data/%s/' % addon):
                return 'removed add-on ' + addon
            if addon == 'plugin.video.fenlight' and re.match(r'userdata/addon_data/plugin\.video\.themoviedb\.helper/players/fenlight\.', name):
                return 'TMDb Helper player for removed Fen Light'
        for pattern, reason in DROP_PATTERNS:
            if fnmatch.fnmatch(name, pattern):
                return reason
        return None

    # 1. Collect every login value in the input (for the final check), from all sources.
    for info in src.infolist():
        name = info.filename
        if name.endswith('/'):
            continue
        if name.endswith('.xml') and '/addon_data/' in name:
            _, removed = scrub_settings(src.read(name).decode('utf-8', 'replace'))
            secrets.update(removed.values())
        elif name.endswith('.db') and ('settings' in name or '/addon_data/' in name) and info.file_size < 20_000_000:
            secrets.update(secrets_in_sqlite(src.read(name)))
        elif name.endswith('SaveData.zip'):
            inner = zipfile.ZipFile(io.BytesIO(src.read(name)))
            for n in inner.namelist():
                secrets.update(re.findall(r'<value>([^<]+)</value>', inner.read(n).decode('utf-8', 'replace')))
        elif name.endswith('tokens_cache.json'):
            secrets.update(re.findall(r'"[^"]*token[^"]*"\s*:\s*"([^"]+)"', src.read(name).decode('utf-8', 'replace')))
    secrets = {s.strip() for s in secrets if len(s.strip()) >= 6 and s.strip().lower() not in TRIVIAL}

    # 2. Copy the input, dropping and scrubbing.
    for info in src.infolist():
        name = info.filename
        if name.endswith('/'):
            continue
        reason = drop_reason(name)
        if reason:
            report['dropped'].setdefault(reason, 0)
            report['dropped'][reason] += 1
            continue
        data = src.read(name)
        if name.startswith('userdata/addon_data/') and name.endswith('.xml'):
            text, removed = scrub_settings(data.decode('utf-8', 'replace'))
            if removed:
                report['scrubbed'][name] = sorted(removed)
                data = text.encode('utf-8')
        out_files[name] = data

    # 3. Refresh add-ons from an up-to-date install.
    if args.addons_from:
        in_zip = {}
        for name in list(out_files):
            p = name.split('/')
            if len(p) == 3 and p[0] == 'addons' and p[2] == 'addon.xml':
                in_zip[p[1]] = addon_version(out_files[name].decode('utf-8', 'replace'))
        for addon in sorted(os.listdir(args.addons_from)):
            folder = os.path.join(args.addons_from, addon)
            xml = os.path.join(folder, 'addon.xml')
            if not os.path.isfile(xml) or addon == WIZARD_ID or addon in args.remove_addon:
                continue
            if any(fnmatch.fnmatch(addon, g) for g in args.skip_addon):
                continue
            with open(xml, encoding='utf-8', errors='replace') as f:
                new_version = addon_version(f.read())
            old_version = in_zip.get(addon)
            if old_version == new_version:
                continue
            if addon.startswith('repository.') and old_version is None:
                continue  # don't add repositories that were not in the build
            for name in [n for n in out_files if n.startswith('addons/%s/' % addon)]:
                del out_files[name]
            for root, dirs, files in os.walk(folder):
                dirs[:] = [d for d in dirs if d != '__pycache__']
                for f in files:
                    if f == 'cache.db' or f.endswith('.log'):
                        continue
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, args.addons_from).replace(os.sep, '/')
                    with open(full, 'rb') as fh:
                        out_files['addons/' + rel] = fh.read()
            (report['replaced'] if old_version else report['added']).append((addon, old_version, new_version))

    # 4. Extra add-on zips.
    for path in args.add_zip:
        extra = zipfile.ZipFile(path)
        top = {n.split('/')[0] for n in extra.namelist()}
        for addon in top:
            for name in [n for n in out_files if n.startswith('addons/%s/' % addon)]:
                del out_files[name]
        for n in extra.namelist():
            if not n.endswith('/'):
                out_files['addons/' + n] = extra.read(n)
        xml = [n for n in extra.namelist() if n.count('/') == 1 and n.endswith('/addon.xml')][0]
        report['added'].append((xml.split('/')[0], None, addon_version(extra.read(xml).decode('utf-8', 'replace'))))

    # 4b. Forget removed add-ons in Kodi's add-on database, so no stale row (e.g. 'disabled') is left behind.
    for name in [n for n in out_files if re.match(r'userdata/Database/Addons\d+\.db$', n)]:
        out_files[name], gone = forget_addons(out_files[name], args.remove_addon)
        if gone:
            report['dropped'].setdefault('add-on database rows of removed add-ons', 0)
            report['dropped']['add-on database rows of removed add-ons'] += gone

    # 4c. Register add-ons that are in the zip but not in the add-on database. Kodi treats add-ons it
    # finds on disk without a database row as new and leaves them disabled (no error, they just don't run).
    origins_db = args.origins_db
    if not origins_db and args.addons_from:
        dbdir = os.path.join(os.path.dirname(os.path.abspath(args.addons_from)), 'userdata', 'Database')
        found = sorted(f for f in os.listdir(dbdir) if re.match(r'Addons\d+\.db$', f)) if os.path.isdir(dbdir) else []
        origins_db = os.path.join(dbdir, found[-1]) if found else None
    in_zip_ids = sorted({n.split('/')[1] for n in out_files if n.count('/') == 2 and n.startswith('addons/') and n.endswith('/addon.xml')})
    for name in [n for n in out_files if re.match(r'userdata/Database/Addons\d+\.db$', n)]:
        out_files[name], registered = register_addons(out_files[name], in_zip_ids, origins_db)
        report['registered'] = registered

    # 5. Verify: no login value from the input may appear anywhere in the output.
    # Values that also appear in published add-on code (built-in default keys, status words
    # like an account type) are not personal; leaving them in would flag every copy of that code.
    public = set()
    code = [d for n, d in out_files.items() if n.startswith('addons/')]
    code += [src.read(n) for n in src.namelist() if n.startswith('addons/') and not n.endswith('/')]
    for s in secrets:
        b = s.encode('utf-8')
        if any(b in d for d in code):
            public.add(s)
    secrets -= public
    print('Ignored {0} values that appear in published add-on code (built-in defaults, status words).'.format(len(public)))
    leaks = {}
    needles = [(s, s.encode('utf-8')) for s in secrets]
    for name, data in out_files.items():
        for s, b in needles:
            if b in data:
                leaks.setdefault(name, 0)
                leaks[name] += 1
    url_creds = [n for n, d in out_files.items()
                 if n.startswith('userdata/') and (re.search(rb'(?i)\w+://[^/\s"<@:]+:[^@\s"<]+@', d)
                                                   or re.search(rb'(?i)X-Forwarded-For=\d', d))]

    # 6. Report (setting names only, never values).
    print('Login values collected from input: {0}'.format(len(secrets)))
    print('Dropped:')
    for reason, count in sorted(report['dropped'].items(), key=lambda x: -x[1]):
        print('  {0:6}  {1}'.format(count, reason))
    print('Scrubbed settings:')
    for name, ids in sorted(report['scrubbed'].items()):
        print('  {0}: {1}'.format(name.split('/')[2], ', '.join(ids)))
    print('Replaced with newer versions:')
    for addon, old, new in report['replaced']:
        print('  {0} {1} -> {2}'.format(addon, old, new))
    print('Added:')
    for addon, _, new in report['added']:
        print('  {0} {1}'.format(addon, new))
    print('Registered as installed and enabled (were missing from the add-on database):')
    for addon, origin in report['registered']:
        print('  {0} (from {1})'.format(addon, origin or 'unknown repository'))

    if leaks or url_creds:
        print('\nVERIFICATION FAILED - output not written.')
        for name, count in sorted(leaks.items()):
            print('  login value(s) still present: {0} ({1})'.format(name, count))
        for name in url_creds:
            print('  URL with user:password@ or a forwarded IP header in: {0}'.format(name))
        return 1

    with zipfile.ZipFile(args.output, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as out:
        for name in sorted(out_files):
            out.writestr(name, out_files[name])
    print('\nVerification passed: none of the {0} login values appear in any of {1} files.'.format(len(secrets), len(out_files)))
    print('Wrote {0} ({1:.1f} MB)'.format(args.output, os.path.getsize(args.output) / 1e6))
    return 0


if __name__ == '__main__':
    sys.exit(main())
