from twilio.rest import Client
from flask import Flask, render_template, request, session, redirect, url_for
import sqlite3
import bcrypt
import requests


app = Flask(__name__)
app.secret_key = 'change-this-secret'  # set a secret key for session management

account_sid = 'AC81bbdd0121e419f77661c57e067b7883'
auth_token = '43c579e185e7608467f61cd169585530'
service_sid = 'VAc29e600fc81669f26f319833cf1ffc64'


def create_table():
    conn = sqlite3.connect('register.db')
    cursor = conn.cursor()

    cursor.execute('''
            CREATE TABLE IF NOT EXISTS user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                passw TEXT,
                number_phone VARCHAR
            )
        ''')

    conn.commit()
    conn.close()


def create_password_hash(passw):
    salt = bcrypt.gensalt()
    hash_passw = bcrypt.hashpw(passw.encode('utf-8'), salt)
    return hash_passw.decode('utf-8')


def register_user(name, passw, number_phone):
    conn = sqlite3.connect('register.db')
    cursor = conn.cursor()

    hash_passw = create_password_hash(passw)

    cursor.execute('INSERT INTO user (name, passw, number_phone) VALUES (?, ?, ?)', (name, hash_passw, number_phone))

    conn.commit()
    conn.close()


def user_exists(name):
    conn = sqlite3.connect('register.db')
    cursor = conn.cursor()
    cursor.execute('SELECT 1 FROM user WHERE name = ?', (name,))
    exists = cursor.fetchone() is not None
    conn.close()
    return exists


def get_user_phone(name):
    conn = sqlite3.connect('register.db')
    cursor = conn.cursor()
    cursor.execute('SELECT number_phone FROM user WHERE name = ?', (name,))
    row = cursor.fetchone()
    conn.close()
    return row[0] if row else None


def verify_hash_passw(passw, hash_passw):
    return bcrypt.checkpw(passw.encode('utf-8'), hash_passw.encode('utf-8'))


def verify_user(name, passw):
    conn = sqlite3.connect('register.db')
    cursor = conn.cursor()

    cursor.execute('SELECT passw FROM user WHERE name = ?', (name,))
    user = cursor.fetchone()

    conn.close()

    if user is not None:
        hash_passw = user[0]
        if verify_hash_passw(passw, hash_passw):
            return True  # Retorna True se a senha estiver correta
    
    return False  # Retorna False se o usuário não for encontrado ou a senha estiver incorreta


def create_verify_service():
    url = 'https://verify.twilio.com/v2/Services'
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    data = {
        'FriendlyName': 'secureLogin'  # Nome amigável do serviço de verificação
    }
    response = requests.post(url, data=data, auth=(account_sid, auth_token), headers=headers)
    service_sid = response.json().get('sid')
    return service_sid

# Envio da solicitação de verificação


def send_verification_sms(number_phone):
    client = Client(account_sid, auth_token)
    verification = client.verify.v2.services(service_sid) \
        .verifications \
        .create(to=number_phone, channel="sms")

    return verification.sid


def check_verification_code(number_phone, code):
    client = Client(account_sid, auth_token)
    check = client.verify.v2.services(service_sid).verification_checks.create(to=number_phone, code=code)
    return getattr(check, 'status', None) == 'approved'


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')

    name = request.form.get('name', '')
    passw = request.form.get('passw', '')
    number_phone = request.form.get('number_phone', '')

    name = name.strip()
    passw = passw.strip()
    number_phone = (number_phone or '').strip()

    # basic validations
    if not name or not passw or not number_phone:
        return render_template('register.html', error='Por favor, preencha todos os campos.')

    # prevent duplicate usernames
    create_table()
    if user_exists(name):
        return render_template('register.html', error='Nome de usuário já existe.')

    # validate phone (basic E.164-like)
    import re
    # accept local or international numbers: digits with optional leading '+'
    if not re.match(r'^\+?\d{7,15}$', number_phone):
        return render_template('register.html', error='Número de telefone inválido. Use dígitos, opcionalmente com +. Ex: +5511999998888 ou 11999998888')

    register_user(name, passw, number_phone)
    return render_template('register.html', message='Usuário cadastrado com sucesso.')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')

    name = request.form.get('name', '').strip()
    passw = request.form.get('passw', '').strip()

    if not name or not passw:
        return render_template('login.html', error='Preencha todos os campos')

    # verify password
    conn = sqlite3.connect('register.db')
    cursor = conn.cursor()
    cursor.execute('SELECT passw FROM user WHERE name = ?', (name,))
    row = cursor.fetchone()
    conn.close()

    if not row or not verify_hash_passw(passw, row[0]):
        return render_template('login.html', error='Nome ou senha inválidos')

    # credentials ok -> send OTP and store pending info
    phone = get_user_phone(name)
    if not phone:
        return render_template('login.html', error='Número de telefone não encontrado para esse usuário')

    try:
        send_verification_sms(phone)
    except Exception as e:
        return render_template('login.html', error=f'Erro ao enviar SMS: {e}')

    session['pending_user'] = name
    session['pending_phone'] = phone
    return redirect(url_for('otp'))


@app.route('/otp', methods=['GET', 'POST'])
def otp():
    if request.method == 'GET':
        if 'pending_user' not in session:
            return redirect(url_for('login'))
        return render_template('otp.html', phone=session.get('pending_phone'))

    code = request.form.get('otp_code', '').strip()
    phone = session.get('pending_phone')

    if not phone or not code:
        return render_template('otp.html', error='Informe o código recebido por SMS', phone=phone)

    try:
        ok = check_verification_code(phone, code)
    except Exception as e:
        return render_template('otp.html', error=f'Erro na verificação: {e}', phone=phone)

    if not ok:
        return render_template('otp.html', error='Código inválido', phone=phone)

    # success -> create authenticated session
    session['user'] = session.pop('pending_user', None)
    session.pop('pending_phone', None)
    return redirect(url_for('dashboard'))


@app.route('/twofactor', methods=['POST'])
def twofactor():
    number_phone = request.form['number_phone']
    otp_code = request.form['otp_code']

    if not number_phone:
        return render_template('index.html', message='Por favor, insira um número de telefone e um código OTP.')

    client = Client(account_sid, auth_token)
    verification_check = client.verify.v2.services(service_sid) \
        .verifications \
        .create(to=number_phone, channel="sms")
    if not otp_code:
        return "invalido"
    if verification_check.status == 'approved':
        return render_template('index.html', message='Verificação aprovada. Acesso concedido.')
    else:
        return render_template('index.html', message='Verificação falhou. Acesso negado.')


@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('index'))


@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html')


if __name__ == '__main__':
    app.run(debug=True)
