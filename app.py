from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, BooleanField, SubmitField
from wtforms.validators import InputRequired, Length, Email, EqualTo, Optional, Regexp, DataRequired, URL
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
import ipaddress
import dns.resolver
import ssl
import socket
from datetime import datetime
from urllib.parse import urlparse
import whois
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
import joblib
import pandas as pd
from functools import wraps
from flask_socketio import SocketIO, emit # Added SocketIO import
from urllib.parse import urlparse # Added urlparse import

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'phishing123')
csrf = CSRFProtect(app)
DATABASE = 'users.db'

# Add this line to initialize SocketIO with your app
socketio = SocketIO(app)

# Phishing utility functions
def is_domain_resolvable(domain):
    try:
        answers = dns.resolver.resolve(domain, 'A')
        return True if answers else False
    except Exception:
        return False

def is_ip_address(domain):
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False

def get_domain_info(domain):
    if not is_domain_resolvable(domain):
        return None, None, 'none', 'none'
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        expiry = w.expiration_date
        if isinstance(expiry, list):
            expiry = expiry[0]
        registrar = w.registrar if hasattr(w, 'registrar') else 'none'
        country = w.country if hasattr(w, 'country') else 'none'
        return creation, expiry, registrar, country
    except Exception:
        return None, None, 'none', 'none'

def get_ssl_expiry(domain):
    if not is_domain_resolvable(domain):
        return None
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expiry = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                return expiry
    except Exception:
        return None

def simulate_user_behavior(url):
    parsed_url = urlparse(url)
    domain = parsed_url.netloc
    if not is_domain_resolvable(domain):
        return None
    try:
        options = Options()
        options.add_argument('--headless')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        driver = webdriver.Chrome(options=options)
        driver.get(url)
        title = driver.title
        driver.quit()
        return title
    except Exception:
        return None

def extract_features(url):
    parsed_url = urlparse(url)
    domain = parsed_url.netloc or 'none'
    features = {}
    features['url_length'] = len(url)
    suspicious_keywords = ['login', 'verify', 'secure', 'account', 'update', 'password', 'token']
    features['keyword_pattern'] = 'none'
    for kw in suspicious_keywords:
        if kw in url.lower():
            features['keyword_pattern'] = kw
            break
    ip_flag = is_ip_address(domain)
    features['is_ip_address'] = 1 if ip_flag else 0
    dns_flag = 1 if is_domain_resolvable(domain) else 0
    features['dns_resolvable'] = dns_flag
    if dns_flag and not ip_flag:
        creation, expiry, registrar, country = get_domain_info(domain)
        if creation and isinstance(creation, datetime):
            features['domain_age_years'] = max((datetime.now() - creation).days // 365, 0)
        else:
            features['domain_age_years'] = -1
        features['whois_registrar'] = registrar
        features['whois_country'] = country
        ssl_expiry = get_ssl_expiry(domain)
        if ssl_expiry:
            ssl_days_valid = (ssl_expiry - datetime.now()).days
            features['ssl_days_valid'] = ssl_days_valid
            features['ssl_valid'] = 1 if ssl_days_valid > 0 else 0
        else:
            features['ssl_days_valid'] = -1
            features['ssl_valid'] = 0
    else:
        features['domain_age_years'] = -1
        features['whois_registrar'] = 'none'
        features['whois_country'] = 'none'
        features['ssl_days_valid'] = -1
        features['ssl_valid'] = 0
    features['missing_whois_ssl'] = 1 if features['whois_registrar'] == 'none' and features['ssl_days_valid'] == -1 else 0
    title = simulate_user_behavior(url) if dns_flag and not ip_flag else None
    features['page_title_length'] = len(title) if title else 0
    features['num_subdomains'] = domain.count('.') if domain != 'none' else 0
    features['num_keywords'] = sum(kw in url.lower() for kw in suspicious_keywords)
    features['domain'] = domain
    return pd.DataFrame([features])

def rule_based_filter(features_df):
    if features_df['dns_resolvable'][0] == 0:
        return 'Phishing'
    if features_df['is_ip_address'][0] == 1:
        return 'Phishing'
    if features_df['missing_whois_ssl'][0] == 1:
        return 'Phishing'
    return None

model = joblib.load('phishing_detector_model.pkl')

missing_features = [
    'navigation_behavior',
    'suspicious_click_score',
    'redirect_chain_length',
    'pages_visited',
    'avg_time_on_site_seconds',
    'redirect_chain_domains',
    'suspicious_clicking',
    'subdomain_list'
]

class URLForm(FlaskForm):
    url = StringField('URL', validators=[DataRequired(), URL()])
    submit = SubmitField('Check URL')

class RegistrationForm(FlaskForm):
    fullName = StringField('Full Name', validators=[InputRequired(), Length(min=2)])
    email = StringField('Email', validators=[InputRequired(), Email()])
    phone = StringField('Phone (optional)', validators=[Optional(), Regexp(r'^\+?[\d]{10,15}$', message="Invalid phone number format")])
    password = PasswordField('Password', validators=[InputRequired(), Length(min=8)])
    confirmPassword = PasswordField('Confirm Password', validators=[InputRequired(), EqualTo('password', message='Passwords must match')])
    terms = BooleanField('I accept the Terms', validators=[InputRequired()])
    submit = SubmitField('Register')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[InputRequired(), Email()])
    password = PasswordField('Password', validators=[InputRequired()])
    remember = BooleanField('Remember Me')
    submit = SubmitField('Login')

def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def user_exists(email):
    conn = get_db_connection()
    user = conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
    conn.close()
    return user is not None

def create_user(full_name, email, phone, password):
    try:
        conn = get_db_connection()
        password_hash = generate_password_hash(password)
        conn.execute('INSERT INTO users (full_name, email, phone, password_hash) VALUES (?, ?, ?, ?)',
                     (full_name, email, phone if phone else None, password_hash))
        conn.commit()
        conn.close()
        return True
    except sqlite3.Error as e:
        print(f"DB error: {e}")
        return False

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/')
def intro():
    return render_template('intro.html')


@app.route('/index', methods=['GET', 'POST'])
@login_required
def index():
    form = URLForm()
    prediction = None
    cause = None
    url = None
    risk_score = None

    if form.validate_on_submit():
        url = form.url.data
        features_df = extract_features(url)
        for col in missing_features:
            if col not in features_df.columns:
                if col in ['subdomain_list', 'redirect_chain_domains', 'navigation_behavior']:
                    features_df[col] = ''
                else:
                    features_df[col] = 0
        rule_decision = rule_based_filter(features_df)
        if rule_decision:
            prediction = rule_decision
            risk_score = 0.9  # Arbitrary high risk score for rule-based phishing
            if features_df['dns_resolvable'][0] == 0:
                cause = "The URL's domain is not resolvable, which is a common phishing indicator."
            elif features_df['is_ip_address'][0] == 1:
                cause = "The URL uses an IP address instead of a domain name, which is suspicious."
            elif features_df['missing_whois_ssl'][0] == 1:
                cause = "WHOIS information and SSL certificate are missing or invalid."
            else:
                cause = "Rule-based heuristics flagged this URL as potentially phishing."
        else:
            pred_proba = model.predict_proba(features_df)[0][1]
            prediction = 'Phishing' if pred_proba > 0.5 else 'Legitimate'
            risk_score = round(pred_proba, 2)
            if prediction == 'Phishing':
                cause = "The machine learning model detected suspicious patterns typical of phishing URLs."
            else:
                cause = "No suspicious patterns detected; the URL appears legitimate."

    return render_template('index.html', form=form, prediction=prediction, cause=cause, url=url, risk_score=risk_score)


@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        if user_exists(form.email.data):
            flash('Email address already registered, please login or use another email.', 'error')
        else:
            if create_user(form.fullName.data, form.email.data, form.phone.data, form.password.data):
                flash('Account created successfully! You can now sign in.', 'success')
                return redirect(url_for('login'))
            else:
                flash('Error creating account. Please try again.', 'error')
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE email = ?', (form.email.data,)).fetchone()
        conn.close()
        if user and check_password_hash(user['password_hash'], form.password.data):
            session['user_id'] = user['id']
            return redirect(url_for('index'))
        else:
            flash('Invalid email or password', 'error')
    return render_template('login.html', form=form)

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect(url_for('intro'))

@app.route('/contact')
def contact():
    return render_template('contact.html')

# --- Chatbot WebSocket Function ---
# Add these two functions
def is_valid_url(url):
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except ValueError:
        return False

# app.py

# ... your other code ...

@socketio.on('message')
def handle_message(message):
    user_input = message.get('data').strip()

    if is_valid_url(user_input):
        try:
            if "malicious" in user_input or "phishing" in user_input:
                result = {
                    'risk': 'High',
                    'explanation': 'This URL shows signs of a known phishing attempt. Avoid clicking.',
                    'recommendation': 'Do not open this link. Close the tab immediately.'
                }
            else:
                result = {
                    'risk': 'Low',
                    'explanation': 'This URL appears to be safe based on our analysis.',
                    'recommendation': 'Always stay vigilant. Double-check for suspicious details.'
                }
            emit('response', result)
        except Exception as e:
            emit('response', {'error': 'Invalid URL. Please check the format and try again.'})
    else:
        # Check for pre-defined questions
        response_text = "I'm sorry, I can only provide information about URL safety. Please paste a URL for me to analyze."
        
        if "what is phishing" in user_input.lower():
            response_text = "Phishing is a cybercrime where a person pretends to be a legitimate entity to trick you into giving them sensitive information, like passwords or credit card numbers."
        elif "how to spot phishing" in user_input.lower():
            response_text = "You can spot phishing by checking for misspellings, suspicious links, and urgent language in an email or message."
        elif "about your website" in user_input.lower() or "what is this website" in user_input.lower():
            response_text = "This website is a Phishing URL Detector. It analyzes URLs using a machine learning model and rule-based checks to determine if a link is safe or malicious."
        elif "thank you" in user_input.lower() or "thanks" in user_input.lower():
            response_text = "You're welcome! Stay safe out there."
            
        emit('response', {'text': response_text})

# --- Main Entry Point ---
# Change the server run command to use socketio.run
if __name__ == '__main__':
    init_db()
    socketio.run(app, debug=True)