from flask import Flask, render_template, request, redirect
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

app = Flask(__name__)

# =========================
# CONFIG
# =========================

app.config['SECRET_KEY'] = 'supersecretkey'

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'

db = SQLAlchemy(app)

# =========================
# LOGIN MANAGER
# =========================

login_manager = LoginManager()

login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# =========================
# MODELS
# =========================

class User(UserMixin, db.Model):

    id = db.Column(db.Integer, primary_key=True)

    username = db.Column(db.String(100), unique=True)

    password = db.Column(db.String(300))


class Device(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    device_name = db.Column(db.String(100))

    ip_address = db.Column(db.String(100))

    status = db.Column(db.String(50))

    threat_level = db.Column(db.String(50))


class Alert(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    message = db.Column(db.String(300))

    severity = db.Column(db.String(50))

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )


class VPNSession(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    username = db.Column(db.String(100))

    ip_address = db.Column(db.String(100))

    country = db.Column(db.String(100))

    login_time = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    status = db.Column(db.String(50))

# =========================
# ROUTES
# =========================

@app.route('/')
def dashboard():

    devices = Device.query.all()

    alerts = Alert.query.all()

    vpn_sessions = VPNSession.query.all()

    return render_template(
        'dashboard.html',
        devices=devices,
        alerts=alerts,
        vpn_sessions=vpn_sessions
    )

@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']

        password = request.form['password']

        user = User.query.filter_by(
            username=username
        ).first()

        if user and check_password_hash(
            user.password,
            password
        ):

            login_user(user)

            return redirect('/')

    return render_template('login.html')

@app.route('/add-device', methods=['POST'])
def add_device():

    device = Device(

        device_name=request.form['device_name'],

        ip_address=request.form['ip_address'],

        status=request.form['status'],

        threat_level=request.form['threat_level']
    )

    db.session.add(device)

    db.session.commit()

    return redirect('/')

# =========================
# RUN APP
# =========================

if __name__ == '__main__':

    with app.app_context():

        db.create_all()

        # Sample User
        if User.query.count() == 0:

            hashed_password = generate_password_hash(
                'admin123'
            )

            admin = User(
                username='admin',
                password=hashed_password
            )

            db.session.add(admin)

        # Sample Devices
        if Device.query.count() == 0:

            sample1 = Device(
                device_name='Laptop-01',
                ip_address='192.168.1.5',
                status='Compliant',
                threat_level='Low'
            )

            sample2 = Device(
                device_name='Unknown Device',
                ip_address='192.168.1.99',
                status='Blocked',
                threat_level='High'
            )

            db.session.add(sample1)
            db.session.add(sample2)

        # Sample Alerts
        if Alert.query.count() == 0:

            alert1 = Alert(
                message='Multiple Failed Login Attempts',
                severity='Critical'
            )

            alert2 = Alert(
                message='Unknown Device Detected',
                severity='High'
            )

            db.session.add(alert1)
            db.session.add(alert2)

        # Sample VPN Sessions
        if VPNSession.query.count() == 0:

            vpn1 = VPNSession(
                username='admin',
                ip_address='103.25.12.5',
                country='India',
                status='Connected'
            )

            vpn2 = VPNSession(
                username='security_user',
                ip_address='88.21.55.9',
                country='Germany',
                status='Connected'
            )

            db.session.add(vpn1)
            db.session.add(vpn2)

        db.session.commit()

    app.run(debug=True)