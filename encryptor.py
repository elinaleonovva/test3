# encryptor.py
"""
Простой шифратор файлов на основе symmetric key (Fernet - cryptography).
Функции:
 - generate_key(path=None) -> bytes (и сохранение в файл если path указан)
 - load_key(path) -> bytes
 - encrypt_file(in_path, out_path=None, key, remove_original=False) -> out_path
 - decrypt_file(in_path, out_path=None, key) -> out_path
"""

from cryptography.fernet import Fernet
from pathlib import Path

def generate_key(path: str | None = None) -> bytes:
    key = Fernet.generate_key()
    if path:
        Path(path).write_bytes(key)
    return key

def load_key(path: str) -> bytes:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Key file not found: {path}")
    return p.read_bytes()

def _default_out_path(in_path: Path, ext: str):
    return in_path.with_suffix(in_path.suffix + ext)

def encrypt_file(in_path: str, key: bytes, out_path: str | None = None, remove_original: bool = False) -> str:
    p = Path(in_path)
    if not p.exists():
        raise FileNotFoundError(f"Input file not found: {in_path}")
    if out_path is None:
        out_path = str(_default_out_path(p, '.enc'))
    f = Fernet(key)
    data = p.read_bytes()
    token = f.encrypt(data)
    Path(out_path).write_bytes(token)
    if remove_original:
        try:
            p.unlink()
        except Exception as e:
            # не подавляем исключение, пусть вызывающий обработает
            raise
    return out_path

def decrypt_file(in_path: str, key: bytes, out_path: str | None = None) -> str:
    p = Path(in_path)
    if not p.exists():
        raise FileNotFoundError(f"Encrypted file not found: {in_path}")
    if out_path is None:
        # если входной файл заканчивается на .enc — удалим .enc
        if p.suffix == '.enc':
            out_path = str(p.with_suffix(''))
        else:
            out_path = str(_default_out_path(p, '.dec'))
    f = Fernet(key)
    token = p.read_bytes()
    try:
        data = f.decrypt(token)
    except Exception as e:
        raise ValueError("Decryption failed (wrong key or corrupted data)") from e
    Path(out_path).write_bytes(data)
    return out_path

# optional helper CLI
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Encrypt/decrypt files with Fernet symmetric key")
    sub = parser.add_subparsers(dest="cmd")

    gk = sub.add_parser("genkey")
    gk.add_argument("--out", help="Save key to file", default=None)

    enc = sub.add_parser("encrypt")
    enc.add_argument("infile")
    enc.add_argument("--keyfile", required=True)
    enc.add_argument("--outfile", default=None)
    enc.add_argument("--remove-original", action="store_true")

    dec = sub.add_parser("decrypt")
    dec.add_argument("infile")
    dec.add_argument("--keyfile", required=True)
    dec.add_argument("--outfile", default=None)

    args = parser.parse_args()
    if args.cmd == "genkey":
        k = generate_key(args.out)
        if args.out is None:
            print(k.decode())
        else:
            print(f"Key saved to {args.out}")
    elif args.cmd == "encrypt":
        key = load_key(args.keyfile)
        out = encrypt_file(args.infile, key, out_path=args.outfile, remove_original=args.remove_original)
        print("Encrypted ->", out)
    elif args.cmd == "decrypt":
        key = load_key(args.keyfile)
        out = decrypt_file(args.infile, key, out_path=args.outfile)
        print("Decrypted ->", out)
    else:
        parser.print_help()
