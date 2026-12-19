
from flask import Flask, render_template, request, send_file
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from werkzeug.utils import secure_filename
from io import BytesIO
import os

app = Flask(__name__)

# Homepage
@app.route('/')
def home():
    return render_template('index.html')


# Encryption and Decryption selection page
@app.route('/secure')
def secure():
    return render_template('encrypt_decrypt.html')


# Encryption page
@app.route('/encrypt')
def encrypt():
    return render_template('file_operation.html', operation='Encrypt')


# Decryption page
@app.route('/decrypt')
def decrypt():
    return render_template('file_operation.html', operation='Decrypt')


# Generate AES-256 key from password
def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return kdf.derive(password.encode())


# Process file encryption and decryption
@app.route('/process/<operation>', methods=['POST'])
def process_file(operation):

    uploaded_file = request.files.get('file')
    password = request.form.get('password', '')

    if not uploaded_file or not uploaded_file.filename:
        return "Please select a file."

    if not password:
        return "Please enter a password."

    filename = secure_filename(uploaded_file.filename)
    file_data = uploaded_file.read()

    try:
        if operation == 'encrypt':

            salt = os.urandom(16)
            nonce = os.urandom(12)

            key = generate_key(password, salt)
            aes = AESGCM(key)

            encrypted_data = aes.encrypt(nonce, file_data, None)

            # Format: marker + salt + nonce + encrypted data
            final_data = b'SF01' + salt + nonce + encrypted_data

            output_name = filename + '.enc'

        elif operation == 'decrypt':

            if not filename.endswith('.enc'):
                return "Please upload a SecureFile encrypted (.enc) file."

            if not file_data.startswith(b'SF01') or len(file_data) < 48:
                return "Invalid or damaged encrypted file."

            salt = file_data[4:20]
            nonce = file_data[20:32]
            encrypted_data = file_data[32:]

            key = generate_key(password, salt)
            aes = AESGCM(key)

            decrypted_data = aes.decrypt(
                nonce, encrypted_data, None
            )

            final_data = decrypted_data
            output_name = filename[:-4]

        else:
            return "Invalid operation."

        return send_file(
            BytesIO(final_data),
            as_attachment=True,
            download_name=output_name,
            mimetype='application/octet-stream'
        )

    except Exception:
        return "Operation failed. Please check your password and file."


if __name__ == '__main__':
    app.run(debug=True)
