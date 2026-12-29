"""ACL ihlali gösterimi: python acl_demo.py boz | boz-erp | duzelt | durum

Yalnızca R2911.txt modelini değiştirir. Gerçek router'a komut göndermez.
"""
import sys
import tempfile
from pathlib import Path

from degisiklik_kontrol import check

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / 'R2911.txt'
# İdari (N4) veritabanına (N33) erişememeli; ERP'ye (N31) erişebilmeli.
DB_DENY = 'deny tcp host 10.45.10.4 host 10.45.50.33 eq 5432'
DB_OPEN = 'permit tcp host 10.45.10.4 host 10.45.50.33 eq 5432'
ERP_DENY = 'deny tcp host 10.45.10.4 host 10.45.40.31 eq 443'


def change(text, mode):
    """Return the ACL text for a mode; always starts from the repaired state."""
    lines = [DB_DENY if x == DB_OPEN else x for x in text.splitlines() if x != ERP_DENY]
    if lines.count(DB_DENY) != 1:
        raise ValueError('R2911.txt içinde beklenen NG10 kuralı bulunamadı; dosya değiştirilmedi.')
    at = lines.index(DB_DENY)
    if mode == 'boz':
        lines[at] = DB_OPEN
    elif mode == 'boz-erp':
        lines.insert(at + 1, ERP_DENY)
    return '\n'.join(lines) + '\n'


def main(mode):
    if mode != 'durum':
        # Write in place: Docker mounts this exact file.
        CONFIG.write_text(change(CONFIG.read_text(encoding='ascii'), mode), encoding='ascii', newline='\n')
    with tempfile.TemporaryDirectory() as tmp:
        failed = check(CONFIG, Path(tmp) / 'acl.xml')
    print('SONUÇ: ACL İHLALİ VAR' if failed else 'SONUÇ: ACL temiz')


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    if len(sys.argv) != 2 or sys.argv[1] not in ('boz', 'boz-erp', 'duzelt', 'durum'):
        raise SystemExit(__doc__)
    try:
        main(sys.argv[1])
    except ValueError as exc:
        raise SystemExit(str(exc))