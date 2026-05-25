# -*- coding: utf-8 -*-
"""
Промышленное хранилище данных с механизмами защиты информации
Выпускная квалификационная работа
Захаров А.О., группа ИСТ
ЛФ КНИТУ-КАИ, 2026
"""

import os
import sqlite3
import hashlib
import secrets
from datetime import datetime
from functools import wraps
from cryptography.fernet import Fernet
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# Инициализация приложения
app = Flask(__name__)
# SECRET_KEY читается из переменной окружения (для стабильности сессий
# при перезапусках сервера); при её отсутствии генерируется случайный.
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 МБ
app.config['DATABASE'] = 'warehouse.db'

# Допустимые расширения файлов
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'doc', 'docx', 'xls', 'xlsx',
                      'csv', 'jpg', 'jpeg', 'png', 'dwg', 'zip'}

# Роли пользователей
ROLES = {
    'admin': 'Администратор',
    'engineer': 'Инженер',
    'operator': 'Оператор',
    'viewer': 'Наблюдатель'
}

# Уровни конфиденциальности
SECURITY_LEVELS = {
    1: 'Открытые данные',
    2: 'Для служебного пользования',
    3: 'Коммерческая тайна',
    4: 'Строго конфиденциально'
}

# Права доступа по ролям (минимальный уровень для просмотра + права на запись/удаление)
ROLE_PERMISSIONS = {
    'admin':    {'max_level': 4, 'can_upload': True,  'can_delete': True,  'can_manage_users': True},
    'engineer': {'max_level': 3, 'can_upload': True,  'can_delete': False, 'can_manage_users': False},
    'operator': {'max_level': 2, 'can_upload': True,  'can_delete': False, 'can_manage_users': False},
    'viewer':   {'max_level': 2, 'can_upload': False, 'can_delete': False, 'can_manage_users': False}
}


# ============================================================
# Подсистема шифрования данных
# ============================================================

def get_encryption_key():
    """Получение или генерация ключа шифрования"""
    key_path = 'secret.key'
    if not os.path.exists(key_path):
        key = Fernet.generate_key()
        with open(key_path, 'wb') as f:
            f.write(key)
    else:
        with open(key_path, 'rb') as f:
            key = f.read()
    return key


def encrypt_file(file_path):
    """Шифрование содержимого файла алгоритмом AES (Fernet)"""
    key = get_encryption_key()
    cipher = Fernet(key)
    with open(file_path, 'rb') as f:
        data = f.read()
    encrypted = cipher.encrypt(data)
    with open(file_path, 'wb') as f:
        f.write(encrypted)


def decrypt_file(file_path):
    """Расшифровка содержимого файла"""
    key = get_encryption_key()
    cipher = Fernet(key)
    with open(file_path, 'rb') as f:
        encrypted = f.read()
    return cipher.decrypt(encrypted)


def calculate_hash(file_path):
    """Расчёт SHA-256 хеша файла для контроля целостности"""
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


# ============================================================
# Работа с базой данных
# ============================================================

def get_db():
    """Получение соединения с БД"""
    conn = sqlite3.connect(app.config['DATABASE'])
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Инициализация базы данных"""
    conn = get_db()
    cur = conn.cursor()

    # Таблица пользователей
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            department TEXT,
            email TEXT,
            is_active INTEGER DEFAULT 1,
            failed_attempts INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    ''')

    # Таблица файлов хранилища
    cur.execute('''
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            mime_type TEXT,
            security_level INTEGER NOT NULL,
            category TEXT,
            description TEXT,
            file_hash TEXT NOT NULL,
            uploaded_by INTEGER NOT NULL,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_encrypted INTEGER DEFAULT 1,
            FOREIGN KEY (uploaded_by) REFERENCES users(id)
        )
    ''')

    # Таблица журнала аудита
    cur.execute('''
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            object_type TEXT,
            object_id INTEGER,
            details TEXT,
            ip_address TEXT,
            result TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Таблица сессий (для отслеживания активных подключений)
    cur.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token TEXT UNIQUE NOT NULL,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')

    # Создание учётной записи администратора по умолчанию
    cur.execute('SELECT COUNT(*) FROM users')
    if cur.fetchone()[0] == 0:
        cur.execute('''
            INSERT INTO users (username, password_hash, full_name, role, department, email)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', ('admin',
              generate_password_hash('Admin123!'),
              'Администратор системы',
              'admin',
              'ИТ-отдел',
              'admin@enterprise.local'))

        # Демо-пользователи
        cur.execute('''
            INSERT INTO users (username, password_hash, full_name, role, department, email)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', ('engineer1',
              generate_password_hash('Engineer123!'),
              'Иванов Иван Иванович',
              'engineer',
              'Производственный отдел',
              'ivanov@enterprise.local'))

        cur.execute('''
            INSERT INTO users (username, password_hash, full_name, role, department, email)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', ('operator1',
              generate_password_hash('Operator123!'),
              'Петров Пётр Петрович',
              'operator',
              'Цех №1',
              'petrov@enterprise.local'))

    conn.commit()
    conn.close()


def log_action(user_id, username, action, object_type=None,
               object_id=None, details=None, result='SUCCESS'):
    """Запись действия в журнал аудита"""
    conn = get_db()
    cur = conn.cursor()
    cur.execute('''
        INSERT INTO audit_log
        (user_id, username, action, object_type, object_id, details, ip_address, result)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (user_id, username, action, object_type, object_id,
          details, request.remote_addr, result))
    conn.commit()
    conn.close()


# ============================================================
# Декораторы доступа
# ============================================================

def login_required(f):
    """Декоратор: требуется аутентификация"""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Для доступа к ресурсу необходима авторизация', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def role_required(*roles):
    """Декоратор: требуется определённая роль"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login'))
            if session.get('role') not in roles:
                log_action(session.get('user_id'), session.get('username'),
                          'ACCESS_DENIED', 'route', None,
                          f'Попытка доступа к {request.path}', 'DENIED')
                flash('Недостаточно прав для выполнения операции', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator


def allowed_file(filename):
    """Проверка допустимого расширения файла"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# ============================================================
# Маршруты приложения
# ============================================================

@app.route('/')
def index():
    """Главная страница (перенаправление)"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Страница авторизации"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Заполните все поля', 'danger')
            return render_template('login.html')

        conn = get_db()
        cur = conn.cursor()
        cur.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cur.fetchone()

        # Блокировка учётной записи при многократных неудачных попытках
        if user and user['failed_attempts'] >= 5:
            log_action(user['id'], username, 'LOGIN_BLOCKED',
                      'user', user['id'],
                      'Учётная запись заблокирована', 'DENIED')
            flash('Учётная запись заблокирована из-за многократных '
                  'неудачных попыток входа. Обратитесь к администратору.',
                  'danger')
            conn.close()
            return render_template('login.html')

        if user and user['is_active'] and \
           check_password_hash(user['password_hash'], password):
            # Успешный вход
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['full_name'] = user['full_name']
            session['role'] = user['role']
            session['role_display'] = ROLES.get(user['role'], 'Пользователь')

            cur.execute('UPDATE users SET last_login = CURRENT_TIMESTAMP, '
                       'failed_attempts = 0 WHERE id = ?', (user['id'],))
            conn.commit()

            log_action(user['id'], username, 'LOGIN', 'user',
                      user['id'], 'Успешная авторизация', 'SUCCESS')
            conn.close()
            flash(f'Добро пожаловать, {user["full_name"]}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            # Неудачная попытка
            if user:
                cur.execute('UPDATE users SET failed_attempts = '
                          'failed_attempts + 1 WHERE id = ?', (user['id'],))
                conn.commit()
                log_action(user['id'], username, 'LOGIN_FAILED',
                          'user', user['id'],
                          'Неверный пароль', 'DENIED')
            else:
                log_action(None, username, 'LOGIN_FAILED', 'user',
                          None, 'Несуществующий пользователь', 'DENIED')
            flash('Неверное имя пользователя или пароль', 'danger')
            conn.close()

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    """Выход из системы"""
    log_action(session.get('user_id'), session.get('username'),
              'LOGOUT', 'user', session.get('user_id'),
              'Выход из системы', 'SUCCESS')
    session.clear()
    flash('Вы успешно вышли из системы', 'info')
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    """Главная страница (информационная панель)"""
    conn = get_db()
    cur = conn.cursor()

    role = session.get('role')
    max_level = ROLE_PERMISSIONS[role]['max_level']

    # Статистика
    cur.execute('SELECT COUNT(*) FROM files WHERE security_level <= ?',
               (max_level,))
    total_files = cur.fetchone()[0]

    cur.execute('SELECT COUNT(*) FROM users WHERE is_active = 1')
    total_users = cur.fetchone()[0]

    cur.execute('SELECT COUNT(*) FROM audit_log '
               'WHERE timestamp >= date("now", "-1 day")')
    recent_events = cur.fetchone()[0]

    cur.execute('SELECT COUNT(*) FROM audit_log '
               'WHERE result = "DENIED" '
               'AND timestamp >= date("now", "-7 day")')
    denied_events = cur.fetchone()[0]

    # Последние действия
    cur.execute('''
        SELECT username, action, details, timestamp, result
        FROM audit_log
        ORDER BY timestamp DESC LIMIT 10
    ''')
    recent_actions = cur.fetchall()

    conn.close()

    return render_template('dashboard.html',
                          total_files=total_files,
                          total_users=total_users,
                          recent_events=recent_events,
                          denied_events=denied_events,
                          recent_actions=recent_actions,
                          permissions=ROLE_PERMISSIONS[role])


@app.route('/files')
@login_required
def files_list():
    """Список файлов хранилища"""
    role = session.get('role')
    max_level = ROLE_PERMISSIONS[role]['max_level']

    conn = get_db()
    cur = conn.cursor()
    cur.execute('''
        SELECT f.*, u.full_name as uploader_name
        FROM files f
        LEFT JOIN users u ON f.uploaded_by = u.id
        WHERE f.security_level <= ?
        ORDER BY f.uploaded_at DESC
    ''', (max_level,))
    files = cur.fetchall()
    conn.close()

    return render_template('files.html', files=files,
                          security_levels=SECURITY_LEVELS,
                          permissions=ROLE_PERMISSIONS[role])


@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_file():
    """Загрузка файла в хранилище"""
    role = session.get('role')
    if not ROLE_PERMISSIONS[role]['can_upload']:
        log_action(session.get('user_id'), session.get('username'),
                  'UPLOAD_DENIED', 'file', None,
                  'Нет прав на загрузку', 'DENIED')
        flash('У вас нет прав на загрузку файлов', 'danger')
        return redirect(url_for('files_list'))

    if request.method == 'POST':
        if 'file' not in request.files:
            flash('Файл не выбран', 'danger')
            return redirect(request.url)

        file = request.files['file']
        if file.filename == '':
            flash('Файл не выбран', 'danger')
            return redirect(request.url)

        if file and allowed_file(file.filename):
            original_name = file.filename
            # Безопасное имя файла + случайный префикс
            stored_name = secrets.token_hex(8) + '_' + \
                         secure_filename(original_name)

            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_name)
            file.save(file_path)

            size = os.path.getsize(file_path)
            file_hash = calculate_hash(file_path)

            # Уровень доступа не выше уровня пользователя
            security_level = min(
                int(request.form.get('security_level', 1)),
                ROLE_PERMISSIONS[role]['max_level']
            )
            category = request.form.get('category', 'Прочее')
            description = request.form.get('description', '')

            # Шифрование файла
            encrypt_file(file_path)

            conn = get_db()
            cur = conn.cursor()
            cur.execute('''
                INSERT INTO files (original_name, stored_name, size, mime_type,
                    security_level, category, description, file_hash, uploaded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (original_name, stored_name, size, file.mimetype,
                  security_level, category, description,
                  file_hash, session['user_id']))
            file_id = cur.lastrowid
            conn.commit()
            conn.close()

            log_action(session['user_id'], session['username'],
                      'FILE_UPLOAD', 'file', file_id,
                      f'Загружен файл "{original_name}" '
                      f'(уровень: {SECURITY_LEVELS[security_level]})',
                      'SUCCESS')
            flash(f'Файл "{original_name}" успешно загружен и зашифрован',
                 'success')
            return redirect(url_for('files_list'))
        else:
            flash('Недопустимое расширение файла', 'danger')

    return render_template('upload.html',
                          security_levels=SECURITY_LEVELS,
                          max_level=ROLE_PERMISSIONS[role]['max_level'])


@app.route('/download/<int:file_id>')
@login_required
def download_file(file_id):
    """Скачивание файла из хранилища"""
    role = session.get('role')
    max_level = ROLE_PERMISSIONS[role]['max_level']

    conn = get_db()
    cur = conn.cursor()
    cur.execute('SELECT * FROM files WHERE id = ?', (file_id,))
    file_record = cur.fetchone()
    conn.close()

    if not file_record:
        log_action(session['user_id'], session['username'],
                  'FILE_DOWNLOAD', 'file', file_id,
                  'Файл не найден', 'DENIED')
        abort(404)

    # Проверка уровня доступа
    if file_record['security_level'] > max_level:
        log_action(session['user_id'], session['username'],
                  'FILE_DOWNLOAD', 'file', file_id,
                  f'Превышение уровня доступа: '
                  f'{file_record["security_level"]} > {max_level}',
                  'DENIED')
        flash('Уровень доступа не позволяет получить данный файл',
             'danger')
        return redirect(url_for('files_list'))

    file_path = os.path.join(app.config['UPLOAD_FOLDER'],
                            file_record['stored_name'])

    if not os.path.exists(file_path):
        log_action(session['user_id'], session['username'],
                  'FILE_DOWNLOAD', 'file', file_id,
                  'Файл отсутствует на диске', 'DENIED')
        flash('Файл отсутствует в хранилище', 'danger')
        return redirect(url_for('files_list'))

    # Расшифровка и временное сохранение
    decrypted_data = decrypt_file(file_path)
    temp_path = os.path.join(app.config['UPLOAD_FOLDER'],
                            'tmp_' + file_record['stored_name'])
    with open(temp_path, 'wb') as f:
        f.write(decrypted_data)

    log_action(session['user_id'], session['username'],
              'FILE_DOWNLOAD', 'file', file_id,
              f'Скачивание файла "{file_record["original_name"]}"',
              'SUCCESS')

    return send_file(temp_path, as_attachment=True,
                    download_name=file_record['original_name'])


@app.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    """Удаление файла"""
    role = session.get('role')
    if not ROLE_PERMISSIONS[role]['can_delete']:
        log_action(session['user_id'], session['username'],
                  'FILE_DELETE', 'file', file_id,
                  'Нет прав на удаление', 'DENIED')
        flash('У вас нет прав на удаление файлов', 'danger')
        return redirect(url_for('files_list'))

    conn = get_db()
    cur = conn.cursor()
    cur.execute('SELECT * FROM files WHERE id = ?', (file_id,))
    file_record = cur.fetchone()

    if file_record:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'],
                                file_record['stored_name'])
        if os.path.exists(file_path):
            os.remove(file_path)
        cur.execute('DELETE FROM files WHERE id = ?', (file_id,))
        conn.commit()

        log_action(session['user_id'], session['username'],
                  'FILE_DELETE', 'file', file_id,
                  f'Удалён файл "{file_record["original_name"]}"',
                  'SUCCESS')
        flash('Файл удалён из хранилища', 'success')

    conn.close()
    return redirect(url_for('files_list'))


@app.route('/users')
@login_required
@role_required('admin')
def users_list():
    """Управление пользователями (только администратор)"""
    conn = get_db()
    cur = conn.cursor()
    cur.execute('SELECT * FROM users ORDER BY created_at DESC')
    users = cur.fetchall()
    conn.close()
    return render_template('users.html', users=users, roles=ROLES)


@app.route('/users/add', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def add_user():
    """Добавление пользователя"""
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        full_name = request.form['full_name'].strip()
        role = request.form['role']
        department = request.form.get('department', '').strip()
        email = request.form.get('email', '').strip()

        if role not in ROLES:
            flash('Недопустимая роль', 'danger')
            return redirect(url_for('add_user'))

        if len(password) < 8:
            flash('Пароль должен содержать не менее 8 символов', 'danger')
            return redirect(url_for('add_user'))

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute('''
                INSERT INTO users (username, password_hash, full_name,
                    role, department, email)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (username, generate_password_hash(password),
                  full_name, role, department, email))
            user_id = cur.lastrowid
            conn.commit()

            log_action(session['user_id'], session['username'],
                      'USER_CREATE', 'user', user_id,
                      f'Создан пользователь "{username}" с ролью '
                      f'{ROLES[role]}', 'SUCCESS')
            flash(f'Пользователь "{username}" создан', 'success')
        except sqlite3.IntegrityError:
            flash('Пользователь с таким логином уже существует',
                 'danger')
        finally:
            conn.close()
        return redirect(url_for('users_list'))

    return render_template('add_user.html', roles=ROLES)


@app.route('/users/toggle/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def toggle_user(user_id):
    """Активация/деактивация пользователя"""
    if user_id == session['user_id']:
        flash('Нельзя заблокировать собственную учётную запись',
             'danger')
        return redirect(url_for('users_list'))

    conn = get_db()
    cur = conn.cursor()
    cur.execute('UPDATE users SET is_active = NOT is_active, '
               'failed_attempts = 0 WHERE id = ?', (user_id,))
    cur.execute('SELECT username, is_active FROM users WHERE id = ?',
               (user_id,))
    user = cur.fetchone()
    conn.commit()
    conn.close()

    state = 'разблокирована' if user['is_active'] else 'заблокирована'
    log_action(session['user_id'], session['username'],
              'USER_TOGGLE', 'user', user_id,
              f'Учётная запись "{user["username"]}" {state}',
              'SUCCESS')
    flash(f'Учётная запись "{user["username"]}" {state}', 'info')
    return redirect(url_for('users_list'))


@app.route('/audit')
@login_required
@role_required('admin')
def audit_log_view():
    """Журнал аудита (только администратор)"""
    filter_action = request.args.get('action', '')
    filter_result = request.args.get('result', '')

    query = 'SELECT * FROM audit_log WHERE 1=1'
    params = []

    if filter_action:
        query += ' AND action = ?'
        params.append(filter_action)
    if filter_result:
        query += ' AND result = ?'
        params.append(filter_result)

    query += ' ORDER BY timestamp DESC LIMIT 200'

    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    logs = cur.fetchall()

    cur.execute('SELECT DISTINCT action FROM audit_log ORDER BY action')
    actions = [row[0] for row in cur.fetchall()]
    conn.close()

    return render_template('audit.html', logs=logs, actions=actions,
                          filter_action=filter_action,
                          filter_result=filter_result)


@app.errorhandler(404)
def not_found(e):
    return render_template('error.html',
                          code=404,
                          message='Запрашиваемый ресурс не найден'), 404


@app.errorhandler(413)
def too_large(e):
    flash('Размер файла превышает допустимый (50 МБ)', 'danger')
    return redirect(url_for('upload_file'))


# ============================================================
# Инициализация при импорте (необходимо для gunicorn)
# ============================================================

init_db()
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)


# ============================================================
# Запуск приложения (только при прямом запуске python app.py)
# ============================================================

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)
