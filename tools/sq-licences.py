# Writes installer\Sequoia-crates.txt: the Rust libraries (crates) built into the bundled sq.exe, with the licence of
# each and the texts of those licences.  Run again whenever the bundled sq.exe changes.
#
#   python tools\sq-licences.py [--cache crates.json]
#
# The crate list comes from sq.exe itself (Rust keeps each crate's source path, name-version, in the binary); the
# licences come from crates.io's public metadata (one request per crate, ~1/s), the licence texts from the SPDX
# licence list.  --cache reuses / stores the crates.io answers.
import json, os, re, sys, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, 'pgp-samples', 'sequoia', 'sq.exe')
OUT = os.path.join(ROOT, 'installer', 'Sequoia-crates.txt')
UA = {'User-Agent': 'licence-list-script/1.0'}


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
        return r.read()


def crates_in(exe):
    data = open(exe, 'rb').read()
    sep, notsep = rb'[/\x5c]', rb'[^/\x5c\x00]'
    pat = re.compile(rb'(?:registry' + sep + rb'src' + sep + notsep + rb'+|vendor)' + sep +
                     rb'([A-Za-z0-9_\-]+?)-(\d+\.\d+\.\d+[A-Za-z0-9.+\-]*)' + sep)
    return sorted(set((a.decode(), b.decode()) for a, b in pat.findall(data)))


def main():
    cache_file = sys.argv[sys.argv.index('--cache') + 1] if '--cache' in sys.argv else None
    cache = json.load(open(cache_file)) if cache_file and os.path.exists(cache_file) else {}
    crates = crates_in(EXE)
    lic = {}
    for name, ver in crates:
        key = f'{name} {ver}'
        if key in cache and cache[key].get('license'):
            lic[key] = cache[key]['license']
            continue
        lic[key] = json.loads(get(f'https://crates.io/api/v1/crates/{name}/{ver}'))['version']['license']
        cache[key] = {'license': lic[key]}
        time.sleep(1.05)
    if cache_file:
        json.dump(cache, open(cache_file, 'w'), indent=1)

    # licence texts: MIT is used wherever a crate offers it; the others where it is the only (or a required) choice
    texts = {}
    for spdx in ('MIT', 'Unicode-3.0', 'bzip2-1.0.6', 'BSL-1.0'):
        texts[spdx] = get(f'https://raw.githubusercontent.com/spdx/license-list-data/main/text/{spdx}.txt').decode('utf-8')

    w = max(len(k) for k in lic) + 2
    lines = [
        'Rust libraries in the bundled Sequoia sq.exe',
        '=============================================',
        '',
        'sq.exe (Sequoia PGP, LGPL-2.0-or-later) is built from the Rust libraries ("crates") listed below, each under',
        'its own open-source licence as published on crates.io. The list was read from the sq.exe that CryptLok',
        'ships (sq 1.5.0, MSYS2 build); a crate that leaves no trace in the program may be missing from it. The full',
        'source of every crate, including its own copyright notices, is on https://crates.io/crates/<name>.',
        '',
        'Where a crate offers a choice ("MIT OR Apache-2.0" and similar), CryptLok passes it on under the MIT licence.',
        'Licence texts: MIT, Unicode-3.0, bzip2-1.0.6 and BSL-1.0 below; Apache-2.0 in OpenSSL-LICENSE.txt (the same',
        'Apache License 2.0); LGPL in Sequoia-COPYING.LIB.txt. MIT: "<copyright holders>" stands for the authors',
        'named in each crate.',
        '',
        f'{"Crate and version":{w}}Licence',
        f'{"-" * (w - 2):{w}}{"-" * 7}',
    ]
    lines += [f'{k:{w}}{v}' for k, v in sorted(lic.items())]
    for spdx, text in texts.items():
        lines += ['', '', '=' * 78, f'{spdx}', '=' * 78, '', text.strip()]
    open(OUT, 'w', encoding='utf-8', newline='\r\n').write('\n'.join(lines) + '\n')
    print(f'{len(lic)} crates written to {OUT}')


if __name__ == '__main__':
    main()
