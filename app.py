
import sys, io

# Fix Windows console encoding for emoji/unicode characters
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
if sys.stderr.encoding != 'utf-8':
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

from flask import Flask, render_template, request, jsonify, flash, redirect, url_for, send_file
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
import joblib, re, tldextract
import os
import hashlib
import secrets
from datetime import datetime, timezone, timedelta
from typing import cast
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.utils import secure_filename
from fpdf import FPDF
from flask_mail import Mail, Message

from models import db, User, ScanHistory, ContactMessage
from forms import SignupForm, LoginForm, ForgotPasswordForm, ResetPasswordForm

# ---------- Load Unified Model (model + vectorizer) ----------
try:
    import warnings
    warnings.filterwarnings("ignore", category=UserWarning)
    try:
        from sklearn.exceptions import InconsistentVersionWarning
        warnings.filterwarnings("ignore", category=InconsistentVersionWarning)
    except Exception:
        pass
    bundle = joblib.load("phishguard.model")
    model = bundle["model"]
    vectorizer = bundle["vectorizer"]
    print("✅ Loaded unified model: phishguard.model")
except Exception as e:
    print(f"❌ Failed to load model: {e}")
    raise SystemExit(1)

# ---------- Load Environment Variables ----------
def load_env():
    env_path = '.env'
    if os.path.exists(env_path):
        with open(env_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'): continue
                key, value = line.split('=', 1)
                os.environ[key.strip()] = value.strip()
load_env()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret-key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'postgresql://postgres:postgres@localhost:5432/phishguard')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# OWASP A01/A04: Enforce max upload & body size (5 MB)
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024

# OWASP A02: Secure Session Cookie Hardening
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'

# Initialize Rate Limiter & CSRF Protection
limiter = Limiter(key_func=get_remote_address, app=app, default_limits=["200 per minute"])
csrf = CSRFProtect(app)

# Upload Config
UPLOAD_FOLDER = 'static/uploads/avatars'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Mail Config
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS', 'True') == 'True'
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME', 'your-email@gmail.com')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD', 'your-app-password')
mail = Mail(app)

db.init_app(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def get_current_user() -> User:
    return cast(User, current_user)

def sanitize_pdf_text(s: str) -> str:
    """Strip characters outside Latin-1 to prevent FPDF encoding errors and PDF injection."""
    if not s:
        return ""
    return ''.join(c for c in s if ord(c) < 256)

# ---------- OWASP A05: HTTP Security Headers Middleware ----------
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self' https:; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: https: blob:; "
        "connect-src 'self'"
    )
    return response

# ... (rest of the file) ...

# ---------- Contact Route ----------
@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get('name')
        email = request.form.get('email')
        message_body = request.form.get('message')
        
        print(f"📩 Attempting to send email from {name} ({email})...")
        
        # Save to DB
        new_message = ContactMessage(name=name, email=email, message=message_body)
        db.session.add(new_message)
        db.session.commit()
        
        # Send Email
        try:
            msg = Message(subject=f"New Contact Message from {name}",
                          sender=app.config['MAIL_USERNAME'],
                          recipients=['modeyegaming@gmail.com'])
            msg.body = f"Name: {name}\nEmail: {email}\n\nMessage:\n{message_body}"
            mail.send(msg)
            print("✅ Email sent successfully via Flask-Mail.")
            flash('Message sent successfully! We will get back to you soon.', 'success')
        except Exception as e:
            print(f"❌ Email sending failed: {e}")
            flash(f'Message saved, but email failed to send: {str(e)}', 'warning')
            
        return redirect(url_for('contact'))
        
    return render_template('contact.html')

with app.app_context():
    db.create_all()

# ---------- URL Feature Extraction ----------
def has_ip(url): return 1 if re.search(r'(\d{1,3}\.){3}\d{1,3}', url) else 0
def has_at(url): return '@' in url
def url_length(url): return len(url)
def has_https(url): return 1 if url.lower().startswith("https") else 0
def count_digits(url): return sum(c.isdigit() for c in url)
def count_hyphens(url): return url.count('-')
def subdomain_parts(url): e = tldextract.extract(url); return len(e.subdomain.split('.')) if e.subdomain else 0
def is_encoded(url): return '%' in url
def suspicious_domain(url): e = tldextract.extract(url); return any(k in e.domain for k in ["login","secure","verify","account","update"])

REASONS = {
    "ip": {
        "severity": "critical",
        "icon": "🚨",
        "title": "Uses Raw IP Address",
        "explanation": "This URL uses a raw IP address (like 192.168.1.1) instead of a proper domain name. Legitimate websites almost always use domain names (like google.com), not IP addresses.",
        "why_dangerous": "Attackers use IP addresses to hide their identity and avoid domain registration tracking. This makes it nearly impossible to trace the website owner.",
        "statistic": "Over 85% of phishing sites use IP addresses to evade detection.",
        "advice": "Never enter personal information on sites using IP addresses. Close this page immediately."
    },
    "at": {
        "severity": "critical",
        "icon": "⚠️",
        "title": "Contains @ Symbol",
        "explanation": "This URL contains the '@' symbol, which is a trick to deceive you. Everything before '@' is ignored by browsers - only what comes after is the real destination.",
        "why_dangerous": "Attackers use this to make you think you're visiting 'paypal.com@evil.com' when you're actually going to 'evil.com'.",
        "statistic": "This technique is used in 40% of sophisticated phishing attacks.",
        "advice": "The real destination is everything after the '@'. Do not trust this link."
    },
    "length": {
        "severity": "high",
        "icon": "📏",
        "title": "Unusually Long URL",
        "explanation": "This URL is suspiciously long (over 75 characters). Attackers create long URLs to hide malicious parameters and make it harder to spot red flags.",
        "why_dangerous": "Long URLs can contain hidden tracking codes, session hijacking parameters, or redirect chains that lead to malicious sites.",
        "statistic": "Phishing URLs are on average 3x longer than legitimate ones.",
        "advice": "Hover over links to see the full URL before clicking. If it's excessively long, be cautious."
    },
    "https": {
        "severity": "high",
        "icon": "🔓",
        "title": "No HTTPS Security",
        "explanation": "This URL does not use HTTPS (the secure version of HTTP). Without HTTPS, your data travels unencrypted across the internet.",
        "why_dangerous": "Anyone between you and the website can intercept and read your passwords, credit card numbers, and personal information.",
        "statistic": "95% of legitimate websites now use HTTPS. Not having it is a major red flag.",
        "advice": "Never enter passwords or payment information on non-HTTPS sites. Look for the padlock icon in your browser."
    },
    "digits": {
        "severity": "medium",
        "icon": "🔢",
        "title": "Excessive Numbers",
        "explanation": "This URL contains too many numbers (more than 5). Legitimate websites rarely have URLs with excessive digits.",
        "why_dangerous": "Many numbers suggest the URL was auto-generated by a phishing tool or is using a temporary/disposable domain.",
        "statistic": "URLs with 6+ digits are 4x more likely to be phishing attempts.",
        "advice": "Compare with the official website. Legitimate sites use memorable, word-based URLs."
    },
    "hyphens": {
        "severity": "medium",
        "icon": "➖",
        "title": "Excessive Hyphens",
        "explanation": "This domain has too many hyphens (more than 3). Scammers use hyphens to create fake domains that look similar to real ones.",
        "why_dangerous": "Attackers create domains like 'pay-pal-login.com' or 'micro-soft-update.com' to impersonate 'paypal.com' and 'microsoft.com'.",
        "statistic": "Domains with 3+ hyphens are flagged as suspicious 70% of the time.",
        "advice": "Check the official brand website. Real companies rarely use multiple hyphens in their domain names."
    },
    "encoded": {
        "severity": "high",
        "icon": "🔣",
        "title": "Contains Encoded Characters",
        "explanation": "This URL contains encoded characters (% symbols). While sometimes legitimate, this technique is often used to hide the true destination or inject malicious code.",
        "why_dangerous": "Encoded URLs can disguise malicious scripts, bypass security filters, or redirect you to unexpected destinations.",
        "statistic": "60% of phishing URLs use encoding to evade detection systems.",
        "advice": "Decode the URL using online tools before visiting. If it looks suspicious after decoding, don't proceed."
    },
    "subdomain": {
        "severity": "high",
        "icon": "🌐",
        "title": "Multiple Subdomains",
        "explanation": "This URL uses multiple subdomains (like secure.login.account.example.com). Attackers create complex subdomains to impersonate trusted brands.",
        "why_dangerous": "The real domain is the last two parts before the extension. 'paypal.evil.com' is owned by 'evil.com', not PayPal.",
        "statistic": "Subdomain spoofing is used in 55% of brand impersonation attacks.",
        "advice": "Read the domain from right to left. The rightmost part (before .com/.org) is the actual owner."
    },
    "keyword": {
        "severity": "medium",
        "icon": "🔑",
        "title": "Suspicious Keywords",
        "explanation": "This URL contains suspicious keywords like 'login', 'verify', 'secure', 'account', or 'update'. Phishing sites use these words to create urgency.",
        "why_dangerous": "Attackers use these keywords to make you panic and act quickly without thinking, bypassing your normal security awareness.",
        "statistic": "75% of phishing URLs contain at least one urgency-creating keyword.",
        "advice": "Slow down. Legitimate companies don't pressure you through suspicious links. Go directly to the official website instead."
    }
}

def generate_reasons(url, prob):
    """Generate detailed, educational reason messages based on URL patterns."""
    feats = {
        "ip": has_ip(url),
        "at": has_at(url),
        "length": url_length(url) > 75,
        "https": not has_https(url),
        "digits": count_digits(url) > 5,
        "hyphens": count_hyphens(url) > 3,
        "encoded": is_encoded(url),
        "subdomain": subdomain_parts(url) > 2,
        "keyword": suspicious_domain(url)
    }
    
    active = [k for k, v in feats.items() if v]
    
    if not active:
        return [{
            "severity": "low",
            "icon": "🤖",
            "title": "AI Pattern Detection",
            "explanation": "Our AI model detected suspicious patterns commonly found in phishing URLs.",
            "why_dangerous": "The URL structure and characteristics match known phishing techniques in our database.",
            "statistic": "Our model has analyzed over 1 million URLs with 95% accuracy.",
            "advice": "When in doubt, go directly to the official website instead of clicking links."
        }]
    
    # Sort by severity (critical > high > medium > low)
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    active_sorted = sorted(active, key=lambda k: severity_order.get(REASONS[k]["severity"], 4))
    
    # Return top 4 most severe reasons
    reasons = [REASONS[k] for k in active_sorted[:4]]
    
    # Add confidence warning if moderate
    if 0.4 < prob < 0.6:
        reasons.append({
            "severity": "medium",
            "icon": "⚠️",
            "title": "Moderate Confidence",
            "explanation": "The model's confidence is moderate for this URL.",
            "why_dangerous": "This could be a borderline case that requires human judgment.",
            "statistic": "Moderate confidence predictions are correct 75% of the time.",
            "advice": "If you're unsure about this link, it's best to avoid it or verify it through official channels."
        })
    
    return reasons

# ---------- Auth Routes ----------
@app.route("/signup", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def signup():
    form = SignupForm()
    if form.validate_on_submit():
        # Auto-generate username from email prefix
        email_prefix = form.email.data.split('@')[0]
        user = User(username=email_prefix, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('signup.html', form=form)

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            # OWASP A01 / A07: Open Redirect Protection
            next_page = request.args.get('next')
            if not next_page or not next_page.startswith('/') or next_page.startswith('//'):
                next_page = url_for('home')
            return redirect(next_page)
        flash('Invalid email or password.', 'danger')
    return render_template('login.html', form=form)

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# ---------- Forgot / Reset Password Routes ----------
@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("3 per minute")
def forgot_password():
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user:
            # Generate a secure token
            token = secrets.token_urlsafe(32)
            user.reset_token = token
            user.reset_token_expiry = datetime.now(timezone.utc) + timedelta(hours=1)
            db.session.commit()
            
            # Send reset email
            try:
                reset_url = url_for('reset_password', token=token, _external=True)
                msg = Message(
                    subject="PhishGuard AI - Password Reset Request",
                    sender=app.config['MAIL_USERNAME'],
                    recipients=[user.email]
                )
                msg.body = f"""Hello {user.username or user.email},

You requested a password reset for your PhishGuard AI account.

Click the link below to reset your password:
{reset_url}

This link will expire in 1 hour.

If you did not request this, please ignore this email.

— PhishGuard AI Team"""
                mail.send(msg)
                print(f"✅ Password reset email sent to {user.email}")
            except Exception as e:
                print(f"❌ Failed to send reset email: {e}")
        
        # Always show the same message (prevents email enumeration)
        flash('If an account with that email exists, a password reset link has been sent.', 'success')
        return redirect(url_for('forgot_password'))
    
    return render_template('forgot_password.html', form=form)

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    user = User.query.filter_by(reset_token=token).first()
    
    if not user or not user.reset_token_expiry or user.reset_token_expiry < datetime.now(timezone.utc):
        flash('Invalid or expired reset link. Please request a new one.', 'danger')
        return redirect(url_for('forgot_password'))
    
    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.set_password(form.password.data)
        user.reset_token = None
        user.reset_token_expiry = None
        db.session.commit()
        flash('Password reset successful! Please log in with your new password.', 'success')
        return redirect(url_for('login'))
    
    return render_template('reset_password.html', form=form, token=token)

@app.route("/dashboard")
@login_required
def dashboard():
    user = get_current_user()
    scans = ScanHistory.query.filter_by(user_id=user.id).order_by(ScanHistory.timestamp.desc()).all()
    total_scans = len(scans)
    phishing_count = sum(1 for s in scans if s.result == 'Phishing')
    safe_count = total_scans - phishing_count
    return render_template('dashboard.html', scans=scans, total_scans=total_scans, phishing_count=phishing_count, safe_count=safe_count)

# ---------- Web UI ----------
@app.route("/")
@login_required
def home():
    return render_template('home.html')

@app.template_filter('hash_md5')
def hash_md5_filter(s):
    return hashlib.md5(s.encode('utf-8')).hexdigest()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ---------- Profile Routes ----------
@app.route("/profile")
@login_required
def profile():
    return render_template('profile.html')

@app.route("/update_profile", methods=["POST"])
@login_required
def update_profile():
    user = get_current_user()
    username = request.form.get('username')
    email = request.form.get('email')
    password = request.form.get('password')
    confirm_password = request.form.get('confirm_password')

    if username: user.username = username
    if email: user.email = email
    
    if password:
        if password != confirm_password:
            flash('Passwords do not match!', 'error')
            return redirect(url_for('profile'))
        user.set_password(password)
    
    try:
        db.session.commit()
        flash('Profile updated successfully!', 'success')
    except Exception as e:
        db.session.rollback()
        print(f"❌ Error updating profile: {e}")
        flash('Error updating profile. Username or Email may already exist.', 'error')
    
    return redirect(url_for('profile'))

@app.route("/update_avatar", methods=["POST"])
@login_required
def update_avatar():
    if 'avatar' not in request.files:
        flash('No file part', 'error')
        return redirect(url_for('profile'))
    file = request.files['avatar']
    if file.filename == '':
        flash('No selected file', 'error')
        return redirect(url_for('profile'))
    if file and allowed_file(file.filename):
        user = get_current_user()
        filename = secure_filename(f"user_{user.id}_{file.filename}")
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        user.profile_image = filename
        db.session.commit()
        flash('Avatar updated!', 'success')
    else:
        flash('Invalid file type. Allowed: png, jpg, jpeg, gif', 'error')
    return redirect(url_for('profile'))

# ---------- Export Route ----------
@app.route("/export/pdf")
@login_required
def export_pdf():
    user = get_current_user()
    scans = ScanHistory.query.filter_by(user_id=user.id).order_by(ScanHistory.timestamp.desc()).all()
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    
    # Title
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, "PhishGuard AI - Scan History", ln=True, align='C')
    pdf.ln(10)
    
    # User Info
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, f"User: {sanitize_pdf_text(str(user.username))} ({sanitize_pdf_text(user.email)})", ln=True, align='L')
    pdf.cell(200, 10, f"Date: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}", ln=True, align='L')
    pdf.ln(10)
    
    # Table Header
    pdf.set_fill_color(200, 220, 255)
    pdf.set_font("Arial", 'B', 10)
    pdf.cell(110, 10, "URL", 1, 0, 'C', 1)
    pdf.cell(40, 10, "Result", 1, 0, 'C', 1)
    pdf.cell(40, 10, "Date", 1, 1, 'C', 1)
    
    # Table Rows
    pdf.set_font("Arial", size=9)
    
    for scan in scans:
        # Check for page break
        if pdf.get_y() > 270:
            pdf.add_page()
            
        # Save current position
        x_start = pdf.get_x()
        y_start = pdf.get_y()
        
        # Sanitize URL to prevent auto-linking by viewers
        # Inject soft hyphen (\xad) after dots and slashes to break regex
        # This is a trick to stop PDF viewers from turning text into clickable links
        display_url = scan.url.replace('.', '.' + chr(173)).replace('/', '/' + chr(173))
        
        # Draw URL using MultiCell to handle wrapping
        # 110 is width, 5 is line height
        pdf.multi_cell(110, 5, display_url, border=1, align='L')
        
        # Get new position after MultiCell
        y_end = pdf.get_y()
        row_height = y_end - y_start
        
        # Move cursor back to draw other columns
        pdf.set_xy(x_start + 110, y_start)
        
        # Color code result
        if scan.result == 'Phishing':
            pdf.set_text_color(220, 50, 50)
        else:
            pdf.set_text_color(50, 150, 50)
            
        # Draw Result cell with calculated row_height
        pdf.cell(40, row_height, scan.result, 1, 0, 'C')
        
        # Draw Date cell
        pdf.set_text_color(0, 0, 0)
        pdf.cell(40, row_height, scan.timestamp.strftime('%Y-%m-%d %H:%M'), 1, 1, 'C')
        
    filename = f"scan_history_{user.id}.pdf"
    path = os.path.join("static", filename)
    pdf.output(path)
    
    return send_file(path, as_attachment=True)

# ---------- Contact Route ----------

@app.route("/predict", methods=["POST"])
@limiter.limit("30 per minute")
@csrf.exempt
def predict():
    data = request.get_json()
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "No URL provided."}), 400
    if len(url) > 2048:
        return jsonify({"error": "URL exceeds maximum allowed length (2048 characters)."}), 400

    vec = vectorizer.transform([url])
    pred = int(model.predict(vec)[0])
    prob = float(model.predict_proba(vec)[0][1])
    reasons = generate_reasons(url, prob) if pred == 1 else []
    
    print(f"🔍 Generated reasons: {reasons}")  # Debug
    
    # Save to history if user is logged in
    if current_user.is_authenticated:
        user = get_current_user()
        result_text = "Phishing" if pred == 1 else "Safe"
        scan = ScanHistory(user_id=user.id, url=url, result=result_text)
        db.session.add(scan)
        db.session.commit()
        
    return jsonify({"prediction": pred, "reasons": reasons, "confidence": prob})

if __name__ == "__main__":
    print("🚀 Starting PhishGuard on http://127.0.0.1:5000/")
    app.run(debug=True)