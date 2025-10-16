# tests/test_encryptor.py
import unittest
import tempfile
from pathlib import Path
from encryptor import generate_key, encrypt_file, decrypt_file, load_key

class TestEncryptor(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.orig = self.tmpdir / "sample.txt"
        self.orig.write_text("Hello, secret world!")
        self.keyfile = self.tmpdir / "key.bin"
        self.key = generate_key(str(self.keyfile))

    def tearDown(self):
        # cleanup all files in tmpdir
        for f in self.tmpdir.glob("*"):
            try:
                f.unlink()
            except:
                pass
        try:
            self.tmpdir.rmdir()
        except:
            pass

    def test_encrypt_decrypt_roundtrip(self):
        enc = encrypt_file(str(self.orig), self.key, out_path=str(self.tmpdir / "sample.txt.enc"))
        self.assertTrue(Path(enc).exists())
        # decrypted output
        dec_out = str(self.tmpdir / "sample_decrypted.txt")
        decrypt_file(enc, self.key, out_path=dec_out)
        self.assertTrue(Path(dec_out).exists())
        self.assertEqual(Path(dec_out).read_text(), "Hello, secret world!")

    def test_encrypted_differs_from_original(self):
        enc = encrypt_file(str(self.orig), self.key)
        data_orig = "Hello, secret world!".encode()
        data_enc = Path(enc).read_bytes()
        self.assertNotEqual(data_enc, data_orig)

    def test_remove_original_after_encrypt(self):
        # create a fresh file
        f2 = self.tmpdir / "to_delete.txt"
        f2.write_text("delete me")
        enc = encrypt_file(str(f2), self.key, remove_original=True)
        self.assertTrue(Path(enc).exists())
        self.assertFalse(f2.exists())

    def test_decrypt_with_wrong_key_raises(self):
        enc = encrypt_file(str(self.orig), self.key)
        wrong_key = generate_key()
        with self.assertRaises(ValueError):
            decrypt_file(enc, wrong_key)

if __name__ == "__main__":
    unittest.main()
