import base64
import json
import os
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x448 import (
    X448PrivateKey,
    X448PublicKey,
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


def generate_private_key() -> str:
    private_key = X448PrivateKey.generate()
    private_b = private_key.private_bytes_raw()
    private_key_b64 = encode_b64(private_b)
    return private_key_b64


def get_public_key(private_key_b64: str) -> str:
    private_b = decode_b64(private_key_b64)
    private_key = X448PrivateKey.from_private_bytes(private_b)
    public_key = private_key.public_key()
    public_b = public_key.public_bytes_raw()
    public_key_b64 = encode_b64(public_b)
    return public_key_b64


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
        ad=None,
        secret=None,
    )
    key = kdf.derive(password.encode())
    return key


def get_shared_key(
    private_key_b64: str,
    peer_public_key_b64: str,
    verification_hash: str,
) -> bytes | None:
    try:
        private_b = decode_b64(private_key_b64)
        private_key = X448PrivateKey.from_private_bytes(private_b)
        public_b = decode_b64(peer_public_key_b64)
        peer_public_key = X448PublicKey.from_public_bytes(public_b)
        shared_key = private_key.exchange(peer_public_key)
        salt = decode_b64(verification_hash)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b'E2EE Chat | X448 | AES-256-GCM',
        )
        derived_key = hkdf.derive(shared_key)
        return derived_key
    except (ValueError, TypeError):
        return None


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


def generate_nonce(nonces: list) -> bytes:
    while True:
        nonce = os.urandom(12)
        nonce_b64 = encode_b64(nonce)
        if nonce_b64 not in nonces:
            return nonce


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


def get_verification_hash(
    public_key_b64: str,
    peer_public_key_b64: str,
) -> str:
    public_key = decode_b64(public_key_b64)
    peer_public_key = decode_b64(peer_public_key_b64)
    first, second = sorted((public_key, peer_public_key))
    digest = hashes.Hash(hashes.SHA256())
    digest.update(first)
    digest.update(second)
    v_hash = digest.finalize()
    v_hash_b64 = encode_b64(v_hash)
    return v_hash_b64


def get_utc_now() -> str:
    utc_now = datetime.now(timezone.utc)
    utc_now_iso = utc_now.isoformat(timespec='seconds')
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


def save_chat(chat_id: str, data: dict) -> None:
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
            'is_peer_public_key_set': True,
        }
        if data['peer_public_key'] == '':
            chat_data['is_peer_public_key_set'] = False
        chats.append(chat_data)
    chats = sorted(chats, key=lambda x: x['chat_id'])
    return render_template('home.html', chats=chats)


@app.get('/create_chat')
def create_chat() -> str:
    chat_id = generate_chat_id()
    return render_template('create_chat.html', chat_id=chat_id)


@app.post('/create_chat')
def create_chat_post() -> Response | str:
    chat_id = request.form['chat_id']
    contact_name = request.form['contact_name'].strip()
    iterations = int(request.form['iterations'])
    lanes = int(request.form['lanes'])
    memory_cost_mib = int(request.form['memory_cost_mib'])
    memory_cost = memory_cost_mib * 1024
    password = request.form['password'].strip()
    salt = generate_salt()
    vault_key = get_vault_key(salt, iterations, lanes, memory_cost, password)
    if request.form.get('test_kdf'):
        return ''
    private_key = generate_private_key()
    public_key = get_public_key(private_key)
    nonces = []
    nonce = generate_nonce(nonces)
    e_contact_name = encrypt_text(contact_name, vault_key, nonce)
    nonces.append(nonce)
    nonce = generate_nonce(nonces)
    e_private_key = encrypt_text(private_key, vault_key, nonce)
    nonces.append(nonce)
    data = {
        'salt': encode_b64(salt),
        'iterations': iterations,
        'lanes': lanes,
        'memory_cost': memory_cost,
        'public_key': public_key,
        'peer_public_key': '',
        'vault': {
            'contact_name': e_contact_name,
            'private_key': e_private_key,
            'verification_hash': '',
            'messages': '',
        }
    }
    save_chat(chat_id, data)
    return redirect(url_for('confirm_chat', chat_id=chat_id))


@app.get('/chat/<chat_id>/confirm_chat')
def confirm_chat(chat_id: str) -> Response | str:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    if data['peer_public_key'] != '':
        return redirect(url_for('chat', chat_id=chat_id))
    context = {
        'chat_id': chat_id,
        'public_key': data['public_key'],
    }
    return render_template('confirm_chat.html', **context)


@app.post('/chat/<chat_id>/confirm_chat')
def confirm_chat_post(chat_id: str) -> Response:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    peer_public_key = request.form['peer_public_key'].strip()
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
    nonces = get_nonces_vault(data['vault'])
    nonce = generate_nonce(nonces)
    v_hash = get_verification_hash(data['public_key'], peer_public_key)
    e_v_hash = encrypt_text(v_hash, vault_key, nonce)        
    data['peer_public_key'] = peer_public_key
    data['vault']['verification_hash'] = e_v_hash
    save_chat(chat_id, data)
    return redirect(url_for('chat', chat_id=chat_id))


@app.get('/chat/<chat_id>')
def chat(chat_id: str) -> Response | str:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    if data['peer_public_key'] == '':
        return redirect(url_for('confirm_chat', chat_id=chat_id))
    return render_template('chat.html', chat_id=chat_id)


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
    v_hash = get_verification_hash(data['public_key'], data['peer_public_key'])
    v_hash_saved = decrypt_text(data['vault']['verification_hash'], vault_key)
    if v_hash != v_hash_saved:
        return {'error': ''}
    context = {
        'chat_id': chat_id,
        'vault_key': encode_b64(vault_key),
        'contact_name': contact_name,
        'v_hash': v_hash,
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
    private_key = decrypt_text(data['vault']['private_key'], vault_key)
    if not private_key:
        return {'error': ''}
    v_hash = get_verification_hash(data['public_key'], data['peer_public_key'])
    shared_key = get_shared_key(private_key, data['peer_public_key'], v_hash)
    messages = []
    if data['vault']['messages']:
        messages_str = decrypt_text(data['vault']['messages'], vault_key)
        messages_dict = json.loads(messages_str)
        messages.extend(messages_dict)
    if operation == 'Encrypt':
        nonces = get_nonces_messages(messages)
        nonce = generate_nonce(nonces)
        e_message = encrypt_text(message, shared_key, nonce)
        msg_data = {
            'text': e_message,
            'created_at': get_utc_now(),
            'is_my_message': True,
        }
        message_output = msg_data
        message_output['text'] = message
        context['encrypted'] = e_message
    elif operation == 'Decrypt':
        d_message = decrypt_text(message, shared_key)
        n_exists = nonce_exists(message, messages)
        if d_message is not None and not n_exists:
            msg_data = {
                'text': message,
                'created_at': get_utc_now(),
                'is_my_message': False,
            }
            message_output = msg_data
            message_output['text'] = d_message
    messages.append(msg_data)
    messages_str = json.dumps(messages)
    nonces = get_nonces_vault(data['vault'])
    nonce = generate_nonce(nonces)
    e_messages = encrypt_text(messages_str, vault_key, nonce)
    data['vault']['messages'] = e_messages
    save_chat(chat_id, data)
    context['msg_data'] = message_output
    return context


@app.post('/chat/<chat_id>/decrypt_messages')
def decrypt_messages(chat_id: str) -> dict:
    data = get_chat(chat_id)
    if data is None:
        abort(404)
    vault_key_b64 = request.form['vault_key'].strip()
    vault_key = decode_b64(vault_key_b64)
    private_key = decrypt_text(data['vault']['private_key'], vault_key)
    v_hash = get_verification_hash(data['public_key'], data['peer_public_key'])
    shared_key = get_shared_key(private_key, data['peer_public_key'], v_hash)
    messages = []
    if data['vault']['messages']:
        messages_str = decrypt_text(data['vault']['messages'], vault_key)
        messages_dict = json.loads(messages_str)
        messages.extend(messages_dict)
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
    nonce = generate_nonce(nonces)
    e_contact_name = encrypt_text(contact_name, vault_key, nonce)
    data['vault']['contact_name'] = e_contact_name
    save_chat(chat_id, data)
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


@app.get('/favicon.ico')
def favicon() -> Response:
    return send_from_directory(
        os.path.join(app.root_path, 'static'),
        'favicon.ico',
        mimetype='image/vnd.microsoft.icon',
    )


if __name__ == '__main__':
    app.run()
