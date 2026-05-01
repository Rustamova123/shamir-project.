from flask import Flask, render_template, request, redirect, session, flash
from models import db, User, Message, AuditLog
import bcrypt
import re
import hmac
import hashlib
from datetime import datetime
from shamir import split_secret, recover_secret
from rsa import sign_message, verify_signature
from flask_mail import Mail, Message as MailMessage 

app = Flask(__name__)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///db.sqlite3'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = 'your-secret-key-here-change-it'

# ========== EMAIL SOZLAMALARI (GMAIL) ==========
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USE_SSL'] = False
app.config['MAIL_USERNAME'] = 'volidarustamova4@gmail.com'  # O'Z EMAILINGIZNI YOZING
app.config['MAIL_PASSWORD'] = 'yo m f z o m a n b j o z t p z'  # APP PASSWORD (16 xonalik)
app.config['MAIL_DEFAULT_SENDER'] = 'volidarustamova4@gmail.com'


db.init_app(app)
mail = Mail(app)


# ========== DATABASE YARATISH ==========
with app.app_context():
    db.create_all()
    # SUPERADMIN yaratish
    if not User.query.filter_by(username="superadmin").first():
        super_password = bcrypt.hashpw("Super123!".encode('utf-8'), bcrypt.gensalt())
        superadmin = User(username="superadmin", password=super_password.decode('utf-8'), role="superadmin")
        db.session.add(superadmin)
        print("✅ Superadmin yaratildi: username=superadmin, password=Super123!")
    
    # Admin yaratish
    if not User.query.filter_by(username="admin").first():
        admin_password = bcrypt.hashpw("Admin123!".encode('utf-8'), bcrypt.gensalt())
        admin = User(username="admin", password=admin_password.decode('utf-8'), role="admin")
        db.session.add(admin)
        print("✅ Admin yaratildi: username=admin, password=Admin123!")
    
    db.session.commit()


# ========== AUDIT LOG FUNKSIYASI ==========
def log_action(user, action):
    """Audit jurnaliga yozish"""
    log = AuditLog(user=user, action=action, time=datetime.now())
    db.session.add(log)
    db.session.commit()


# ========== HMAC YARATISH ==========
def create_hmac(message, key="secret_key"):
    return hmac.new(
        key.encode(),
        message.encode(),
        hashlib.sha256
    ).hexdigest()


def verify_hmac(message, old_hmac, key="secret_key"):
    new_hmac = create_hmac(message, key)
    return new_hmac == old_hmac


# ========== HOME ==========
@app.route("/")
def home():
    # Agar foydalanuvchi tizimga kirgan bo'lsa, dashboardga yubor
    if "user" in session:
        return redirect("/dashboard")
    # Aks holda login sahifasiga yubor
    return redirect("/login")


# ========== REGISTER ==========
@app.route("/register", methods=["GET", "POST"])
def register():
    # Agar tizimga kirgan bo'lsa, dashboardga yubor
    if "user" in session:
        return redirect("/dashboard")
    
    error = None
    success = None
    
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        
        # Parol talablarini tekshirish
        errors = []
        if len(password) < 8:
            errors.append("Parol kamida 8 belgidan iborat bo'lishi kerak")
        if not re.search(r'[A-Z]', password):
            errors.append("Parolda kamida 1 ta katta harf bo'lishi kerak")
        if not re.search(r'[a-z]', password):
            errors.append("Parolda kamida 1 ta kichik harf bo'lishi kerak")
        if not re.search(r'[0-9]', password):
            errors.append("Parolda kamida 1 ta raqam bo'lishi kerak")
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            errors.append("Parolda kamida 1 ta maxsus belgi (!@#$%^&* va b.) bo'lishi kerak")
        
        if errors:
            error = "<br>".join(errors)
        else:
            # Foydalanuvchi mavjudligini tekshirish
            existing_user = User.query.filter_by(username=username).first()
            if existing_user:
                error = "Bu username allaqachon mavjud!"
            else:
                try:
                    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
                    user = User(username=username, password=hashed.decode('utf-8'), role="user")
                    db.session.add(user)
                    db.session.commit()
                    log_action(username, "Ro'yxatdan o'tdi")
                    success = "Ro'yxatdan o'tdingiz! Endi tizimga kiring."
                    # Formani tozalash uchun GET ga qaytaramiz
                    return render_template("login.html", success=success)
                except Exception as e:
                    error = f"Xatolik: {e}"
    
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    # Agar tizimga kirgan bo'lsa, dashboardga yubor
    if "user" in session:
        return redirect("/dashboard")
    
    error = None
    success = request.args.get("success") or None
    
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        
        user = User.query.filter_by(username=username).first()
        
        if user and bcrypt.checkpw(password.encode('utf-8'), user.password.encode('utf-8')):
            session["user"] = user.username
            session["role"] = user.role
            log_action(username, "Tizimga kirdi")
            # MUHIM: dashboardga redirect
            return redirect("/dashboard")
        else:
            log_action(username if username else "unknown", "Noto'g'ri login urinishi")
            error = "Login yoki parol xato!"
    
    return render_template("login.html", error=error, success=success)

# ========== DASHBOARD ==========
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    
    return render_template(
        "dashboard.html",
        user=session["user"],
        role=session["role"]
    )


# ========== LOGOUT ==========
@app.route("/logout")
def logout():
    if "user" in session:
        log_action(session["user"], "Tizimdan chiqdi")
    session.clear()
    return redirect("/login")



# ========== XABAR YUBORISH (HMAC) ==========
@app.route("/send", methods=["GET", "POST"])
def send():
    if "user" not in session:
        return redirect("/login")
    
    if request.method == "POST":
        receiver = request.form["receiver"]
        text = request.form["text"]
        
        # HMAC yaratish
        mac = create_hmac(text)
        
        msg = Message(
            sender=session["user"],
            receiver=receiver,
            text=text,
            hmac=mac
        )
        
        db.session.add(msg)
        db.session.commit()
        
        # Auditga yozish
        log_action(session["user"], f"Xabar yubordi → {receiver}")
        
        flash("✅ Xabar yuborildi!", "success")
        return redirect("/send")
    
    return render_template("send.html")


# ========== XABARLARNI KO'RISH (HMAC VERIFY) ==========
@app.route("/messages")
def messages():
    if "user" not in session:
        return redirect("/login")
    
    # Foydalanuvchiga kelgan xabarlar
    msgs = Message.query.filter_by(receiver=session["user"]).all()
    
    result = []
    for m in msgs:
        is_valid = verify_hmac(m.text, m.hmac)
        result.append({
            "sender": m.sender,
            "text": m.text,
            "hmac": m.hmac,
            "valid": is_valid
        })
    
    return render_template("messages.html", messages=result)


# ========== ADMIN PANEL ==========
@app.route("/admin")
def admin_panel():
    if "user" not in session or session.get("role") not in ['admin', 'superadmin']:
        flash("⚠️ Bu sahifaga kirish huquqi faqat adminlar uchun!", "danger")
        return redirect("/dashboard")
    
    users = User.query.all()
    return render_template("admin.html", users=users)


# ========== SHAMIR + EMAIL (ULUSHLARNI EMAILGA YUBORISH) ==========
@app.route("/shamir_email", methods=["GET", "POST"])
def shamir_email():
    if "user" not in session:
        return redirect("/login")
    
    shares_created = False
    emails_list = []
    k_value = None
    error = None
    recovered = None
    
    if request.method == "POST":
        action = request.form.get("action")
        
        if action == "create":
            secret_text = request.form.get("secret", "AES_SECRET_KEY_123")
            n = int(request.form.get("n", 3))
            k = int(request.form.get("k", 2))
            emails_str = request.form.get("emails", "")
            
            emails_list = [e.strip() for e in emails_str.split(',') if e.strip()]
            
            if len(emails_list) != n:
                error = f"Email manzillari soni ({len(emails_list)}) ulushlar soniga ({n}) teng bo'lishi kerak!"
                return render_template("shamir_email.html", error=error)
            
           # Ulushlarni yaratish (to'g'ridan-to'g'ri matn bilan)
            shares_list = split_secret(secret_text, n, k)
            
            # Emailga yuborish
            success_count = 0
            for i, (share, email) in enumerate(zip(shares_list, emails_list)):
                try:
                    msg = MailMessage(
                        subject=f"Shamir Secret - Ulush {i+1}",
                        recipients=[email],
                        html=f"""
                        <h2>🔐 Shamir Secret Sharing</h2>
                        <p>Sizga maxfiy kalitning <b>{i+1}-ulushi</b> yuborildi.</p>
                        <p><b>Ulush:</b></p>
                        <code style="background:#f0f0f0;padding:10px;display:block;word-break:break-all;">
                        {share}
                        </code>
                        <p><b>⚠️ MUHIM:</b> Bu ulushni hech kim bilan baham mang!</p>
                        <p>Kalitni tiklash uchun kamida {k} ta ulush kerak.</p>
                        """
                    )
                    mail.send(msg)
                    success_count += 1
                    log_action(session["user"], f"Shamir ulush {i+1} → {email} ga yuborildi")
                except Exception as e:
                    print(f"Email xatosi: {e}")
            
            if success_count == n:
                return render_template("shamir_email.html", shares_created=True, emails=emails_list, k=k)
            else:
                error = f"{n} ta ulushdan faqat {success_count} tasi yuborildi!"
                return render_template("shamir_email.html", error=error)
        
        elif action == "recover":
            k = int(request.form.get("k", 2))
            shares = []
            
            for i in range(k):
                share = request.form.get(f"share{i}", "")
                if share:
                    shares.append(share)
            
            if len(shares) >= k:
                recovered = recover_secret(shares, k)
                if recovered:
                    log_action(session["user"], "Shamir kaliti tiklandi")
                    return render_template("shamir_email.html", recovered=recovered)
                else:
                    error = "Ulushlar noto'g'ri! Tiklash mumkin emas."
            else:
                error = f"Kamida {k} ta ulush kerak!"
            
            return render_template("shamir_email.html", error=error)
    
    return render_template("shamir_email.html", shares_created=shares_created)
    


# ========== AUDIT JURNALINI KO'RISH (FAQAT ADMIN UCHUN) ==========
@app.route("/logs")
def view_logs():
    if "user" not in session or session.get("role") not in ['admin', 'superadmin']:
        flash("⚠️ Audit jurnalini faqat admin ko'ra oladi!", "danger")
        return redirect("/dashboard")
    
    logs = AuditLog.query.order_by(AuditLog.time.desc()).all()
    
    output = "<h2>📋 Audit Jurnali</h2><table border='1' cellpadding='5'>"
    output += "<tr><th>Foydalanuvchi</th><th>Amal</th><th>Vaqt</th></tr>"
    for l in logs:
        output += f"<tr><td>{l.user}</td><td>{l.action}</td><td>{l.time}</td></tr>"
    output += "</table><br><a href='/admin'>⬅ Ortga</a>"
    
    return output


@app.route("/audit")
def view_audit():
    if "user" not in session or session.get("role") not in ['admin', 'superadmin']:
        flash("⚠️ Audit jurnalini faqat admin ko'ra oladi!", "danger")
        return redirect("/dashboard")
    
    logs = AuditLog.query.order_by(AuditLog.time.desc()).all()
    return render_template("audit.html", logs=logs)



# ========== RSA INTERAKTIF (IMZO VA TEKSHIRISH) ==========
@app.route("/rsa_interactive")
def rsa_interactive():
    if "user" not in session:
        return redirect("/login")
    
    return render_template("rsa_interactive.html", 
                         signed_message=None, 
                         signature=None, 
                         verify_result=None)


@app.route("/rsa_sign", methods=["POST"])
def rsa_sign():
    if "user" not in session:
        return redirect("/login")
    
    message = request.form.get("message", "")
    
    # Xabarni imzolash
    signature = sign_message(message)
    
    log_action(session["user"], f"RSA imzo yaratildi: {message[:30]}...")
    
    return render_template("rsa_interactive.html", 
                         signed_message=message, 
                         signature=signature,
                         verify_result=None)


@app.route("/rsa_verify", methods=["POST"])
def rsa_verify():
    if "user" not in session:
        return redirect("/login")
    
    original_message = request.form.get("original_message", "")
    original_signature = request.form.get("original_signature", "")
    message_to_verify = request.form.get("message_to_verify", "")
    
    # Imzoni tekshirish
    is_valid = verify_signature(message_to_verify, original_signature)
    
    # Xabar o'zgartirilganmi?
    tampered = (original_message != message_to_verify)
    
    log_action(session["user"], f"RSA imzo tekshirildi: {'✅ To\'g\'ri' if is_valid else '❌ Xato'}")
    
    return render_template("rsa_interactive.html", 
                         signed_message=original_message,
                         signature=original_signature,
                         verify_result=is_valid,
                         tampered=tampered)



@app.route("/change_role/<int:user_id>", methods=["POST"])
def change_role(user_id):
    # Faqat superadmin rol o'zgartira oladi
    if "user" not in session or session.get("role") != "superadmin":
        flash("⚠️ Rol o'zgartirish huquqi faqat superadmin uchun!", "danger")
        return redirect("/dashboard")
    
    user = User.query.get(user_id)
    new_role = request.form.get("role")
    
    if user and new_role in ['user', 'admin', 'superadmin']:
        old_role = user.role
        user.role = new_role
        db.session.commit()
        log_action(session["user"], f"{user.username} roli {old_role} → {new_role} ga o'zgartirildi")
        flash(f"✅ {user.username} roli {new_role} ga o'zgartirildi!", "success")
    
    return redirect("/admin")



@app.route("/delete_user/<int:user_id>")
def delete_user(user_id):
    if "user" not in session or session.get("role") not in ['admin', 'superadmin']:
        flash("⚠️ Foydalanuvchini o'chirish huquqi faqat adminlar uchun!", "danger")
        return redirect("/dashboard")
    
    user = User.query.get(user_id)
    
    # O'zini o'chirishning oldini olish
    if user.username == session["user"]:
        flash("❌ O'zingizni o'chira olmaysiz!", "danger")
        return redirect("/admin")
    
    # Superadminni faqat superadmin o'chira oladi
    if user.role == "superadmin" and session.get("role") != "superadmin":
        flash("❌ Superadminni faqat superadmin o'chira oladi!", "danger")
        return redirect("/admin")
    
    if user:
        username = user.username
        db.session.delete(user)
        db.session.commit()
        log_action(session["user"], f"{username} foydalanuvchisini o'chirdi")
        flash(f"✅ {username} foydalanuvchisi o'chirildi!", "success")
    
    return redirect("/admin")


@app.route("/make_super")
def make_super():
    import bcrypt
    # AVVAL O'CHIRISH
    User.query.filter_by(username="superadmin").delete()
    db.session.commit()
    
    # KEYIN YARATISH
    pwd = bcrypt.hashpw("Super123!".encode('utf-8'), bcrypt.gensalt())
    u = User(username="superadmin", password=pwd.decode('utf-8'), role="superadmin")
    db.session.add(u)
    db.session.commit()
    return "✅ Superadmin yaratildi! Username: superadmin, Password: Super123!"




@app.route("/check_session")
def check_session():
    if "user" not in session:
        return "No session"
    return f"""
    <h3>Session ma'lumotlari:</h3>
    user: {session["user"]}<br>
    role: {session["role"]}<br>
    <a href="/logout">Chiqish</a> | <a href="/dashboard">Dashboard</a>
    """



# ========== SERVERNI ISHGA TUSHIRISH ==========
if __name__ == "__main__":
        app.run(debug=True, host='0.0.0.0', port=5000, ssl_context=('cert.pem', 'key.pem'))

        # app.run(debug=True, host='0.0.0.0', port=5000)


    # Muhitni aktiv qilish
    # venv\Scripts\activate