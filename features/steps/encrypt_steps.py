from behave import given, when, then
from pathlib import Path
from encryptor import generate_key, encrypt_file, decrypt_file, load_key

@given('существует файл "{filename}" с содержимым "{content}"')
def step_create_file(context, filename, content):
    Path(filename).write_text(content, encoding='utf-8')

@given('сохранён симметричный ключ "{keyfile}"')
def step_generate_key(context, keyfile):
    generate_key(keyfile)

@when('я выполняю шифрование файла "{filename}" с использованием ключа "{keyfile}" и сохраняю результат как "{encfile}"')
def step_encrypt_file(context, filename, keyfile, encfile):
    key = load_key(keyfile)
    encrypt_file(filename, key, out_path=encfile)

@then('файл "{encfile}" должен существовать')
def step_check_encrypted_exists(context, encfile):
    assert Path(encfile).exists(), f"Файл {encfile} не найден!"

@then('я могу расшифровать файл "{encfile}" с использованием ключа "{keyfile}" в новый файл "{decfile}"')
def step_decrypt_file(context, encfile, keyfile, decfile):
    key = load_key(keyfile)
    decrypt_file(encfile, key, out_path=decfile)

@then('содержимое файла "{decfile}" должно быть "{expected}"')
def step_check_content(context, decfile, expected):
    actual = Path(decfile).read_text(encoding='utf-8').strip()
    assert actual == expected, f"Ожидалось: '{expected}', получено: '{actual}'"
