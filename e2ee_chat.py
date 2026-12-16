import base64
import json
import os
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.x448 import (
    X448PrivateKey,
    X448PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag
from flask import (
    Flask,
    Response,
    request,
    render_template,
    redirect,
    url_for,
    send_from_directory,
    abort,
)

app = Flask(__name__)

CHAT_DIR = os.path.join(app.root_path, 'chats')


def encode_b64(bytes: bytes) -> str:
    return base64.b64encode(bytes).decode()


def decode_b64(text: str) -> bytes:
    return base64.b64decode(text)


def generate_keys_x448() -> tuple[str, str]:
    private_key = X448PrivateKey.generate()
    private_key_b64 = encode_b64(private_key.private_bytes_raw())
    public_key = private_key.public_key()
    public_key_b64 = encode_b64(public_key.public_bytes_raw())
    return private_key_b64, public_key_b64


def generate_keys_mlkem() -> tuple[str, str]:
    private_key = MLKEM1024PrivateKey.generate()
    private_key_b64 = encode_b64(private_key.private_bytes_raw())
    public_key = private_key.public_key()
    public_key_b64 = encode_b64(public_key.public_bytes_raw())
    return private_key_b64, public_key_b64


def generate_salt() -> bytes:
    salts = []
    for file in os.listdir(CHAT_DIR):
        chat_id = os.path.splitext(file)[0]
        data = get_chat(chat_id)
        salts.append(data['salt'])
    while True:
        salt = os.urandom(16)
        salt_b64 = encode_b64(salt)
        if salt_b64 not in salts:
            return salt


def get_vault_key(
    salt: bytes,
    iterations: int,
    lanes: int,
    memory_cost: int,
    password: str,
) -> bytes:
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
        ad=b'E2EE Chat | Vault key',
        secret=None,
    )
    key = kdf.derive(password.encode())
    return key


def get_shared_key(
    private_key_x448: str,
    peer_public_key_x448: str,
    shared_secret_mlkem: bytes,
    verification_hash: str,
) -> bytes | None:
    try:
        private_b = decode_b64(private_key_x448)
        private_key = X448PrivateKey.from_private_bytes(private_b)
        public_b = decode_b64(peer_public_key_x448)
        peer_public_key = X448PublicKey.from_public_bytes(public_b)
        shared_key_x448 = private_key.exchange(peer_public_key)
        shared_key = shared_key_x448 + shared_secret_mlkem
        salt = decode_b64(verification_hash)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b'E2EE Chat | Shared key',
        )
        derived_key = hkdf.derive(shared_key)
        return derived_key
    except (ValueError, TypeError):
        return None


def get_verification_hash(
    public_key_x448: str,
    peer_public_key_x448: str,
    public_key_mlkem: str,
    ciphertext_mlkem: str,
) -> str:
    keys = [public_key_x448, peer_public_key_x448]
    keys.extend([public_key_mlkem, ciphertext_mlkem])
    for i, val in enumerate(keys):
        keys[i] = decode_b64(val)
    sorted_keys = sorted(keys)
    digest = hashes.Hash(hashes.SHA256())
    for i in sorted_keys:
        digest.update(i)
    v_hash = digest.finalize()
    v_hash_b64 = encode_b64(v_hash)
    return v_hash_b64


def get_nonces_vault(vault: dict) -> list:
    nonces = []
    for value in vault.values():
        nonce_b64 = value.split('|')[0]
        nonces.append(nonce_b64)
    return nonces


def get_nonces_messages(messages: list) -> list:
    nonces = []
    for msg in messages:
        nonce_b64 = msg['text'].split('|')[0]
        nonces.append(nonce_b64)
    return nonces


def generate_nonce(nonces: list) -> tuple[bytes, list]:
    while True:
        nonce = os.urandom(12)
        nonce_b64 = encode_b64(nonce)
        if nonce_b64 not in nonces:
            nonces.append(nonce_b64)
            return nonce, nonces


def nonce_exists(text: str, nonces: list) -> bool:
    nonce_b64 = text.split('|')[0]
    if nonce_b64 in nonces:
        return True
    else:
        return False


def encrypt_text(plaintext: str, key: bytes, nonce: bytes) -> str:
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    nonce_b64 = encode_b64(nonce)
    ciphertext_b64 = encode_b64(ciphertext)
    encrypted_text = '|'.join((nonce_b64, ciphertext_b64))
    return encrypted_text


def decrypt_text(encrypted_text: str, key: bytes) -> str | None:
    try:
        nonce_b64 = encrypted_text.split('|')[0]
        ciphertext_b64 = encrypted_text.split('|')[1]
        nonce = decode_b64(nonce_b64)
        ciphertext = decode_b64(ciphertext_b64)
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode()
    except (ValueError, TypeError, IndexError, InvalidTag):
        return None


def get_utc_now() -> str:
    utc_now = datetime.now(timezone.utc)
    utc_now_iso = utc_now.isoformat(timespec='seconds')
    utc_now_iso = utc_now_iso.replace('+00:00', 'Z')
    return utc_now_iso


def create_chat_folder() -> None:
    os.makedirs(CHAT_DIR, exist_ok=True)


def generate_chat_id() -> str:
    create_chat_folder()
    while True:
        chat_id = os.urandom(5).hex()
        path = os.path.join(CHAT_DIR, f'{chat_id}.json')
        if not os.path.exists(path):
            return chat_id


def get_chat(chat_id: str) -> dict | None:
    path = os.path.join(CHAT_DIR, f'{chat_id}.json')
    if not os.path.isfile(path):
        return None
    with open(path, 'r', encoding='utf-8') as file:
        return json.load(file)


def save_chat(chat_id: str, data: dict, key: bytes) -> None:
    h = hmac.HMAC(key, hashes.SHA256())
    data_str = json.dumps(data)
    h.update(data_str.encode())
    signature = h.finalize()
    data['signature'] = encode_b64(signature)
    path = os.path.join(CHAT_DIR, f'{chat_id}.json')
    with open(path, 'w', encoding='utf-8') as file:
        json.dump(data, file, indent=2)


@app.get('/')
def home() -> str:
    create_chat_folder()
    chats = []
    for file in os.listdir(CHAT_DIR):
        chat_id = os.path.splitext(file)[0]
        data = get_chat(chat_id)
        chat_data = {
            'chat_id': chat_id,
            'is_shared_key_set': True,
        }
        if data['vault']['shared_key'] == '':
            chat_data['is_shared_key_set'] = False
        chats.append(chat_data)
    chats = sorted(chats, key=lambda x: x['chat_id'])
    return render_template('home.html', chats=chats, tab='home')


@app.get('/initiate-exchange')
def initiate_exchange() -> str:
    chat_id = generate_chat_id()
    return render_template('create_chat.html', chat_id=chat_id, tab='initiate')


@app.post('/initiate-exchange')
def initiate_exchange_post() -> str:
    chat_id = request.form['chat_id']
    contact_name = request.form['contact_name'].strip()
    iterations = int(request.form['iterations'])
    lanes = int(request.form['lanes'])
    memory_cost = int(request.form['memory_cost_mib']) * 1024
    password = request.form['password'].strip()
    salt = generate_salt()
    vault_key = get_vault_key(salt, iterations, lanes, memory_cost, password)
    if request.form.get('test_kdf'):
        return ''
    private_key_x448, public_key_x448 = generate_keys_x448()
    nonces = []
    nonce, nonces = generate_nonce(nonces)
    e_contact_name = encrypt_text(contact_name, vault_key, nonce)
    nonce, nonces = generate_nonce(nonces)
    e_private_key = encrypt_text(private_key_x448, vault_key, nonce)
    private_key_mlkem, public_key_mlkem = generate_keys_mlkem()
    nonce, nonces = generate_nonce(nonces)
    e_private_key_mlkem = encrypt_text(private_key_mlkem, vault_key, nonce)
    data = {
        'salt': encode_b64(salt),
        'iterations': iterations,
        'lanes': lanes,
        'memory_cost': memory_cost,
        'vault': {
            'contact_name': e_contact_name,
            'shared_key': '',
            'private_key_x448': e_private_key,
            'private_key_mlkem': e_private_key_mlkem,
        },
        'public_key_x448': public_key_x448,
        'public_key_mlkem': public_key_mlkem,
        'verification_hash': '',
        'messages': [],
    }
    save_chat(chat_id, data, vault_key)
    return redirect(url_for('chat', chat_id=chat_id))


@app.get('/accept-exchange')
def accept_exchange() -> str:
    chat_id = generate_chat_id()
    return render_template('create_chat.html', chat_id=chat_id, tab='accept')


@app.post('/accept-exchange')
def accept_exchange_post() -> str:
    chat_id = request.form['chat_id']
    contact_name = request.form['contact_name'].strip()
    iterations = int(request.form['iterations'])
    lanes = int(request.form['lanes'])
    memory_cost = int(request.form['memory_cost_mib']) * 1024
    password = request.form['password'].strip()
    peer_public_keys = request.form['peer_public_key'].strip()
    salt = generate_salt()
    vault_key = get_vault_key(salt, iterations, lanes, memory_cost, password)
    if request.form.get('test_kdf'):
        return ''
    private_key_x448, public_key_x448 = generate_keys_x448()
    peer_public_key_x448 = peer_public_keys.split('|')[0]
    public_key_mlkem = peer_public_keys.split('|')[1]
    public_b = decode_b64(public_key_mlkem)
    loaded_public_key = MLKEM1024PublicKey.from_public_bytes(public_b)
    shared_secret_mlkem, ciphertext_mlkem = loaded_public_key.encapsulate()
    ciphertext_b64 = encode_b64(ciphertext_mlkem)
    v_hash = get_verification_hash(
        public_key_x448,
        peer_public_key_x448,
        public_key_mlkem,
        ciphertext_b64,
    )
    shared_key = get_shared_key(
        private_key_x448,
        peer_public_key_x448,
        shared_secret_mlkem,
        v_hash,
    )
    nonces = []
    nonce, nonces = generate_nonce(nonces)
    e_contact_name = encrypt_text(contact_name, vault_key, nonce)
    nonce, nonces = generate_nonce(nonces)
    e_shared_key = encrypt_text(encode_b64(shared_key), vault_key, nonce)
    data = {
        'salt': encode_b64(salt),
        'iterations': iterations,
        'lanes': lanes,
        'memory_cost': memory_cost,
        'vault': {
            'contact_name': e_contact_name,
            'shared_key': e_shared_key,
        },
        'public_key_x448': public_key_x448,
        'ciphertext_mlkem': ciphertext_b64,
        'verification_hash': v_hash,
        'messages': [],
    }
    save_chat(chat_id, data, vault_key)
    return redirect(url_for('chat', chat_id=chat_id))


@app.get('/chat/<chat_id>/confirm')
def confirm_chat(chat_id: str) -> Response | str:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    if data['vault']['shared_key']:
        return redirect(url_for('chat', chat_id=chat_id))
    public_key = data['public_key_x448'] + '|' + data['public_key_mlkem']
    context = {
        'chat_id': chat_id,
        'public_key': public_key,
        'tab': 'confirm',
    }
    return render_template('confirm_chat.html', **context)


@app.post('/chat/<chat_id>/confirm')
def confirm_chat_post(chat_id: str) -> Response:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    peer_public_key = request.form['peer_public_key'].strip()
    peer_public_key_x448 = peer_public_key.split('|')[0]
    ciphertext_mlkem = peer_public_key.split('|')[1]
    password = request.form['password'].strip()
    vault_key = get_vault_key(
        decode_b64(data['salt']),
        data['iterations'],
        data['lanes'],
        data['memory_cost'],
        password,
    )
    contact_name = decrypt_text(data['vault']['contact_name'], vault_key)
    if not contact_name:
        return redirect(url_for('confirm_chat', chat_id=chat_id))
    private_key_x448 = decrypt_text(data['vault']['private_key_x448'], vault_key)
    private_key_mlkem_b64 = decrypt_text(data['vault']['private_key_mlkem'], vault_key)
    private_b = decode_b64(private_key_mlkem_b64)
    private_key_mlkem = MLKEM1024PrivateKey.from_seed_bytes(private_b)
    shared_secret_mlkem = private_key_mlkem.decapsulate(decode_b64(ciphertext_mlkem))
    v_hash = get_verification_hash(
        data['public_key_x448'],
        peer_public_key_x448,
        data['public_key_mlkem'],
        ciphertext_mlkem,
    )
    shared_key = get_shared_key(
        private_key_x448,
        peer_public_key_x448,
        shared_secret_mlkem,
        v_hash,
    )
    nonces = get_nonces_vault(data['vault'])
    nonce, nonces = generate_nonce(nonces)
    e_shared_key = encrypt_text(encode_b64(shared_key), vault_key, nonce)
    del data['public_key_x448']
    del data['public_key_mlkem']
    del data['vault']['private_key_x448']
    del data['vault']['private_key_mlkem']
    data['vault']['shared_key'] = e_shared_key
    data['verification_hash'] = v_hash
    data['messages'] = []
    save_chat(chat_id, data, vault_key)
    return redirect(url_for('chat', chat_id=chat_id))


@app.get('/chat/<chat_id>')
def chat(chat_id: str) -> Response | str:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    if data['vault']['shared_key'] == '':
        return redirect(url_for('confirm_chat', chat_id=chat_id))
    context = {
        'chat_id': chat_id,
        'tab': 'chat',
        'v_hash': data['verification_hash'],
    }
    if data.get('ciphertext_mlkem') and data['messages'] == []:
        public_key = data['public_key_x448'] + '|' + data['ciphertext_mlkem']
        context['public_key'] = public_key
    return render_template('chat.html', **context)


@app.post('/chat/<chat_id>/unlock_chat')
def unlock_chat(chat_id: str) -> dict:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    password = request.form['password'].strip()
    vault_key = get_vault_key(
        decode_b64(data['salt']),
        data['iterations'],
        data['lanes'],
        data['memory_cost'],
        password,
    )
    contact_name = decrypt_text(data['vault']['contact_name'], vault_key)
    if not contact_name:
        return {'error': ''}
    context = {
        'chat_id': chat_id,
        'vault_key': encode_b64(vault_key),
        'contact_name': contact_name,
    }
    return context


@app.post('/chat/<chat_id>/new_message')
def new_message(chat_id: str) -> dict:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    context = {}
    vault_key_b64 = request.form['vault_key'].strip()
    message = request.form['message'].strip()
    operation = request.form['operation']
    vault_key = decode_b64(vault_key_b64)
    shared_key = decrypt_text(data['vault']['shared_key'], vault_key)
    shared_key = decode_b64(shared_key)
    messages = []
    messages.extend(data['messages'])
    nonces = get_nonces_messages(messages)
    if operation == 'Encrypt':
        nonce, nonces = generate_nonce(nonces)
        e_message = encrypt_text(message, shared_key, nonce)
        msg_data = {
            'text': e_message,
            'created_at': get_utc_now(),
            'is_mine': True,
        }
        text_output = message
        context['encrypted'] = e_message
    elif operation == 'Decrypt':
        if data.get('public_key_x448'):
            del data['public_key_x448']
            del data['ciphertext_mlkem']

        d_message = decrypt_text(message, shared_key)
        n_exists = nonce_exists(message, nonces)
        if d_message is not None and not n_exists:
            msg_data = {
                'text': message,
                'created_at': get_utc_now(),
                'is_mine': False,
            }
            text_output = d_message
    messages.append(msg_data)
    data['messages'] = messages
    save_chat(chat_id, data, vault_key)
    msg_data_output = msg_data
    msg_data_output['text'] = text_output
    context['msg_data'] = msg_data_output
    return context


@app.post('/chat/<chat_id>/decrypt_messages')
def decrypt_messages(chat_id: str) -> dict:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    vault_key_b64 = request.form['vault_key'].strip()
    vault_key = decode_b64(vault_key_b64)
    shared_key = decrypt_text(data['vault']['shared_key'], vault_key)
    shared_key = decode_b64(shared_key)
    messages = []
    messages.extend(data['messages'])
    for msg in messages:
        d_message = decrypt_text(msg['text'], shared_key)
        if d_message:
            msg['text'] = d_message
    return {'messages': messages}


@app.post('/chat/<chat_id>/change_contact_name')
def change_contact_name(chat_id: str) -> dict:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    vault_key_b64 = request.form['vault_key'].strip()
    vault_key = decode_b64(vault_key_b64)        
    contact_name = request.form['contact_name'].strip()
    nonces = get_nonces_vault(data['vault'])
    nonce, nonces = generate_nonce(nonces)
    e_contact_name = encrypt_text(contact_name, vault_key, nonce)
    data['vault']['contact_name'] = e_contact_name
    save_chat(chat_id, data, vault_key)
    return {'contact_name': contact_name}


@app.post('/chat/<chat_id>/delete_chat')
def delete_chat(chat_id: str) -> Response:
    path = os.path.join(CHAT_DIR, f'{chat_id}.json')
    if not os.path.isfile(path):
        abort(404)
    os.remove(path)
    return redirect(url_for('home'))


@app.get('/chats/<chat_id>.json')
def chat_file(chat_id: str) -> Response:
    return send_from_directory(
        os.path.join(CHAT_DIR),
        f'{chat_id}.json',
        mimetype='application/json',
    )


if __name__ == '__main__':
    app.run()
