# APKLeaks source attribution

Vendored from `/home/kali/apkleaks`, upstream dwisiswant0/apkleaks, version 2.6.3,
commit `dd5271a3f3302732f7ad9f5c36e9704fff49193f`. License: Apache-2.0 (LICENSE).

`config/regexes.json`, `config/notkeyhacks.json`, `colors.py` and VERSION are unchanged.
The active default catalog is regexes.json; notkeyhacks is not implicitly enabled.

Changes to upstream Python source:
- Package-relative imports; pyaxmlparser imported lazily in apk_info (the integrated
  scanner consumes JADX output and does not invoke APK parsing or downloads).
- Optional callback in util.finder records file/line for the same first match per
  line, keeping readlines, search, sorted set and decoding behavior unchanged.
- Optional callback in APKLeaks.extract records exactly the value printed after
  LinkFinder filtering and quote removal.

The adapter invokes the actual finder and extract methods sequentially, avoiding
the upstream unjoined extraction-thread race. The report preserves upstream
`package` and `results: [{name, matches}]`, plus the console text. UI entries use
the printed values and merge their locations. Note: upstream JSON contains raw
LinkFinder strings including quotes/MIME matches that its console suppresses.

Parity requires the same input APK, JADX release/options and pattern catalog.
APK Lens runs JADX with resources enabled and scans only java/ (JADX output),
without adding Apktool, smali or other decompiler output. Full values are retained
to match CLI; generic redaction and the adapted scan's file/finding limits do not
apply. A 600-second process timeout produces failed, never a clean empty result.
