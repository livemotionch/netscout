#!/usr/bin/env python3
"""Builds NetScout/oui.tsv from the IEEE Registration Authority public listings.

Download the three CSVs first:
  https://standards-oui.ieee.org/oui/oui.csv      (MA-L, 24-bit)
  https://standards-oui.ieee.org/oui28/mam.csv    (MA-M, 28-bit)
  https://standards-oui.ieee.org/oui36/oui36.csv  (MA-S, 36-bit)

Usage: python3 -I Tools/make-oui.py oui.csv mam.csv oui36.csv > NetScout/oui.tsv
Output: one line per prefix, "HEXPREFIX<TAB>Organization", sorted.
"""
import csv, re, sys

SUFFIX = re.compile(r'[,\s]+(inc\.?|incorporated|corp\.?|corporation|co\.?|ltd\.?|limited|llc|gmbh|ag|s\.?a\.?|'
                    r'b\.?v\.?|pty|plc|oy|ab|s\.?r\.?l\.?|s\.?p\.?a\.?|technologies|technology|electronics|'
                    r'international|company|group|holdings?)\.?$', re.I)

def clean(name):
    name = re.sub(r'\s+', ' ', name).strip()
    for _ in range(4):
        shorter = SUFFIX.sub('', name).strip(' ,.')
        if shorter == name or not shorter:
            break
        name = shorter
    if name.isupper() and len(name) > 4:   # "SYNERGY SYSTEMS" -> "Synergy Systems"
        name = ' '.join(w if len(w) <= 3 else w.capitalize() for w in name.split())
    return name.replace('\t', ' ')

rows = {}
for path in sys.argv[1:]:
    with open(path, newline='', encoding='utf-8', errors='replace') as f:
        for r in csv.DictReader(f):
            prefix = r['Assignment'].strip().upper()
            name = r['Organization Name'].strip()
            if re.fullmatch(r'[0-9A-F]{6,9}', prefix) and name and name.lower() not in ('private', 'ieee registration authority'):
                rows[prefix] = clean(name)
for prefix in sorted(rows):
    print(f"{prefix}\t{rows[prefix]}")
