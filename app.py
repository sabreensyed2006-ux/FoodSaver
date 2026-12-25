
import os
import secrets
import razorpay
from dotenv import load_dotenv
from flask import jsonify, abort
load_dotenv()
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from flask import url_for
from flask import Flask, render_template, request, redirect, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from database import get_connection

app = Flask(__name__)
app.secret_key = "change-this-to-a-long-random-secret"
serializer = URLSafeTimedSerializer(app.secret_key)


# Role-based access protection
def role_required(role):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if 'user_id' not in session:
                return redirect('/login')

            if session.get('role') != role:
                return "Access denied!", 403

            return func(*args, **kwargs)
        return wrapper
    return decorator


def close_db(cursor, conn):
    if cursor:
        cursor.close()
    if conn and conn.is_connected():
        conn.close()


# HOME PAGE
@app.route('/')
def home():
    return render_template('index.html')


# REGISTRATION
@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':
        name = request.form['name'].strip()
        email = request.form['email'].strip().lower()
        password = request.form['password']
        role = request.form['role']

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect('/register')

        if role not in ['Donor', 'NGO', 'Volunteer']:
            flash("Please select a valid role.")
            return redirect('/register')

        conn = None
        cursor = None

        try:
            conn = get_connection()
            cursor = conn.cursor()

            hashed_password = generate_password_hash(password)

            cursor.execute("""
                INSERT INTO users (name, email, password, role)
                VALUES (%s, %s, %s, %s)
            """, (name, email, hashed_password, role))

            conn.commit()
            flash("Registration successful! Please login.")

            return redirect('/login')

        except Exception:
            if conn:
                conn.rollback()
            flash("Email already registered or registration failed.")
            return redirect('/register')

        finally:
            close_db(cursor, conn)

    return render_template('register.html')


# LOGIN
@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']

        conn = None
        cursor = None

        try:
            conn = get_connection()
            cursor = conn.cursor(dictionary=True)

            cursor.execute(
                "SELECT * FROM users WHERE email = %s",
                (email,)
            )

            user = cursor.fetchone()

            if user and check_password_hash(user['password'], password):

                session.clear()
                session['user_id'] = user['id']
                session['name'] = user['name']
                session['role'] = user['role']

                if user['role'] == 'Donor':
                    return redirect('/donor')

                if user['role'] == 'NGO':
                    return redirect('/ngo')

                if user['role'] == 'Volunteer':
                    return redirect('/volunteer')

            flash("Invalid email or password.")
            return redirect('/login')

        except Exception:
            flash("Unable to connect to the database.")
            return redirect('/login')

        finally:
            close_db(cursor, conn)

    return render_template('login.html')


# DONOR DASHBOARD
@app.route('/donor', methods=['GET', 'POST'])
@role_required('Donor')
def donor():

    conn = None
    cursor = None

    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)

        if request.method == 'POST':

            food_name = request.form['food_name'].strip()
            quantity = int(request.form['quantity'])
            food_type = request.form['food_type']
            location = request.form['location'].strip()
            available_until = request.form['available_until']
            contact = request.form['contact'].strip()

            if quantity <= 0 or food_type not in ['Veg', 'Non-Veg']:
                flash("Please enter valid food details.")
                return redirect('/donor')

            cursor.execute("""
                INSERT INTO donations
                (donor_id, food_name, quantity, food_type,
                 location, available_until, contact)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (
                session['user_id'],
                food_name,
                quantity,
                food_type,
                location,
                available_until,
                contact
            ))

            conn.commit()
            flash("Food donation added successfully!")
            return redirect('/donor')

        cursor.execute("""
            SELECT * FROM donations
            WHERE donor_id = %s
            ORDER BY id DESC
        """, (session['user_id'],))

        donations = cursor.fetchall()

        total = len(donations)
        available = sum(
            1 for d in donations if d['status'] == 'Available'
        )

        return render_template(
            'donor.html',
            donations=donations,
            total=total,
            available=available
        )

    except Exception as e:
        if conn:
            conn.rollback()
        return f"Error: {e}", 500

    finally:
        close_db(cursor, conn)


# NGO DASHBOARD
@app.route('/ngo', methods=['GET', 'POST'])
@role_required('NGO')
def ngo():

    conn = None
    cursor = None

    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)

        if request.method == 'POST':

            donation_id = int(request.form['donation_id'])

            cursor.execute("""
                SELECT id FROM donations
                WHERE id = %s AND status = 'Available'
                AND available_until > NOW()
            """, (donation_id,))

            donation = cursor.fetchone()

            if not donation:
                flash("This donation is no longer available.")
                return redirect('/ngo')

            cursor.execute("""
                SELECT id FROM food_requests
                WHERE donation_id = %s
            """, (donation_id,))

            if cursor.fetchone():
                flash("This food donation has already been requested.")
                return redirect('/ngo')

            cursor.execute("""
                INSERT INTO food_requests (donation_id, ngo_id)
                VALUES (%s, %s)
            """, (donation_id, session['user_id']))

            cursor.execute("""
                UPDATE donations SET status = 'Requested'
                WHERE id = %s AND status = 'Available'
            """, (donation_id,))

            conn.commit()
            flash("Food request submitted successfully!")
            return redirect('/ngo')

        cursor.execute("""
            SELECT d.*, u.name AS donor_name
            FROM donations d
            JOIN users u ON d.donor_id = u.id
            WHERE d.status = 'Available'
            AND d.available_until > NOW()
            ORDER BY d.id DESC
        """)

        donations = cursor.fetchall()

        cursor.execute("""
            SELECT r.id, r.status, d.food_name, d.quantity
            FROM food_requests r
            JOIN donations d ON r.donation_id = d.id
            WHERE r.ngo_id = %s
            ORDER BY r.id DESC
        """, (session['user_id'],))

        my_requests = cursor.fetchall()

        return render_template(
            'ngo.html',
            donations=donations,
            my_requests=my_requests
        )

    except Exception as e:
        if conn:
            conn.rollback()
        return f"Error: {e}", 500

    finally:
        close_db(cursor, conn)


# VOLUNTEER DASHBOARD
@app.route('/volunteer', methods=['GET', 'POST'])
@role_required('Volunteer')
def volunteer():

    conn = None
    cursor = None

    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)

        if request.method == 'POST':

            request_id = int(request.form['request_id'])
            action = request.form['action']

            if action == 'accept':

                cursor.execute("""
                    UPDATE food_requests
                    SET volunteer_id = %s, status = 'Accepted'
                    WHERE id = %s AND status = 'Pending'
                    AND volunteer_id IS NULL
                """, (session['user_id'], request_id))

                if cursor.rowcount == 1:
                    cursor.execute("""
                        UPDATE donations d
                        JOIN food_requests r
                        ON d.id = r.donation_id
                        SET d.status = 'Assigned'
                        WHERE r.id = %s
                    """, (request_id,))

                    flash("Pickup accepted successfully!")
                else:
                    flash("This pickup is no longer available.")

            elif action == 'complete':

                cursor.execute("""
                    UPDATE food_requests
                    SET status = 'Delivered'
                    WHERE id = %s
                    AND volunteer_id = %s
                    AND status = 'Accepted'
                """, (request_id, session['user_id']))

                if cursor.rowcount == 1:
                    cursor.execute("""
                        UPDATE donations d
                        JOIN food_requests r
                        ON d.id = r.donation_id
                        SET d.status = 'Distributed'
                        WHERE r.id = %s
                    """, (request_id,))

                    flash("Delivery marked as completed!")
                else:
                    flash("Unable to update this delivery.")

            conn.commit()
            return redirect('/volunteer')

        cursor.execute("""
            SELECT r.id AS request_id, r.status,
                   d.food_name, d.quantity, d.location,
                   d.contact, d.available_until,
                   n.name AS ngo_name,
                   u.name AS donor_name
            FROM food_requests r
            JOIN donations d ON r.donation_id = d.id
            JOIN users n ON r.ngo_id = n.id
            JOIN users u ON d.donor_id = u.id
            WHERE r.status = 'Pending'
               OR r.volunteer_id = %s
            ORDER BY r.id DESC
        """, (session['user_id'],))

        tasks = cursor.fetchall()

        return render_template('volunteer.html', tasks=tasks)

    except Exception as e:
        if conn:
            conn.rollback()
        return f"Error: {e}", 500

    finally:
        close_db(cursor, conn)


# LOGOUT
@app.route('/logout')
def logout():
    session.clear()
    flash("You have logged out successfully.")
    return redirect('/login')


import os
import smtplib
from email.message import EmailMessage

# Generate a secure password reset token
def generate_reset_token(email):
    return serializer.dumps(email, salt='password-reset-salt')


def verify_reset_token(token):
    try:
        return serializer.loads(
            token,
            salt='password-reset-salt',
            max_age=900
        )
    except (BadSignature, SignatureExpired):
        return None


# Send reset email
def send_reset_email(email, reset_link):
    msg = EmailMessage()
    msg['Subject'] = 'FoodSaver Password Reset'
    msg['From'] = os.environ.get('FOODSAVER_MAIL')
    msg['To'] = email

    msg.set_content(
        f"""Hello,

We received a password reset request for your FoodSaver account.

Click the link below to reset your password:

{reset_link}

This link expires in 15 minutes.

If you did not request this, please ignore this email.
"""
    )

    with smtplib.SMTP('smtp.gmail.com', 587) as smtp:
        smtp.starttls()
        smtp.login(
            os.environ['FOODSAVER_MAIL'],
            os.environ['FOODSAVER_MAIL_PASSWORD']
        )
        smtp.send_message(msg)


# FORGOT PASSWORD
@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():

    if request.method == 'POST':
        email = request.form['email'].strip().lower()

        conn = None
        cursor = None

        try:
            conn = get_connection()
            cursor = conn.cursor()

            cursor.execute(
                "SELECT id FROM users WHERE email = %s",
                (email,)
            )

            user = cursor.fetchone()

            if user:
                token = generate_reset_token(email)
                reset_link = url_for(
                    'reset_password',
                    token=token,
                    _external=True
                )

                if os.environ.get('FOODSAVER_MAIL') and os.environ.get('FOODSAVER_MAIL_PASSWORD'):
                    send_reset_email(email, reset_link)
                else:
                    # Local development testing only
                    print("PASSWORD RESET LINK:", reset_link)

            flash("If the account exists, reset instructions have been sent.")
            return redirect('/forgot-password')

        except Exception as e:
            app.logger.error("Password reset request failed: %s", e)
            flash("Unable to process your request. Please try again.")

        finally:
            close_db(cursor, conn)

    return render_template('forgot_password.html')


# RESET PASSWORD
@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):

    email = verify_reset_token(token)

    if not email:
        return "This password reset link is invalid or has expired."

    if request.method == 'POST':
        password = request.form['password']
        confirm_password = request.form['confirm_password']

        if len(password) < 8:
            flash("Password must have at least 8 characters.")
            return redirect(request.path)

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(request.path)

        conn = None
        cursor = None

        try:
            conn = get_connection()
            cursor = conn.cursor()

            hashed_password = generate_password_hash(password)

            cursor.execute("""
                UPDATE users
                SET password = %s
                WHERE email = %s
            """, (hashed_password, email))

            conn.commit()

            flash("Password changed successfully! Please login.")
            return redirect('/login')

        except Exception:
            if conn:
                conn.rollback()
            flash("Unable to update password. Please try again.")

        finally:
            close_db(cursor, conn)

    return render_template('reset_password.html')
import os
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
def payment_client():
    return razorpay.Client(auth=(
        os.environ["RAZORPAY_KEY_ID"],
        os.environ["RAZORPAY_KEY_SECRET"]
    ))


@app.route("/money-donation")
def money_donation():
    if "donation_csrf" not in session:
        session["donation_csrf"] = secrets.token_urlsafe(32)
    return render_template("money_donation.html")


@app.route("/money-donation/order", methods=["POST"])
def donation_order():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400)

    token = session.get("donation_csrf")
    submitted = data.get("csrf")
    if not token or not isinstance(submitted, str):
        abort(403)
    if not secrets.compare_digest(token.encode(), submitted.encode()):
        abort(403)

    rupees = data.get("rupees")
    if type(rupees) is not int or not 1 <= rupees <= 10000:
        return jsonify(error="Enter ₹1 to ₹10,000"), 400

    amount = rupees * 100
    order = payment_client().order.create({
        "amount": amount,
        "currency": "INR"
    })

    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO money_donations
                (user_id, amount_paise, order_id)
            VALUES (%s, %s, %s)
        """, (session.get("user_id"), amount, order["id"]))
        conn.commit()
        session["donation_order_id"] = order["id"]
    except Exception:
        conn.rollback()
        raise
    finally:
        close_db(cursor, conn)

    return jsonify(
        order_id=order["id"],
        amount=amount,
        key=os.environ["RAZORPAY_KEY_ID"]
    )
@app.route("/money-donation/verify", methods=["POST"])
def verify_donation():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Invalid request"), 400

    token = session.get("donation_csrf")
    submitted = data.get("csrf")
    if not token or not isinstance(submitted, str):
        abort(403)
    if not secrets.compare_digest(token.encode(), submitted.encode()):
        abort(403)

    order_id = data.get("razorpay_order_id")
    payment_id = data.get("razorpay_payment_id")
    signature = data.get("razorpay_signature")

    if not all(isinstance(v, str) and v
               for v in (order_id, payment_id, signature)):
        return jsonify(error="Missing payment details"), 400

    if order_id != session.get("donation_order_id"):
        abort(403)

    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT id, order_id, amount_paise
            FROM money_donations
            WHERE order_id = %s
        """, (order_id,))
        row = cursor.fetchone()
        if not row:
            return jsonify(error="Order not found"), 404

        client = payment_client()
        client.utility.verify_payment_signature({
            "razorpay_order_id": row["order_id"],
            "razorpay_payment_id": payment_id,
            "razorpay_signature": signature
        })

        payment = client.payment.fetch(payment_id)
        if (payment["order_id"] != row["order_id"]
            or payment["amount"] != row["amount_paise"]
            or payment["currency"] != "INR"
            or payment["status"] != "captured"):
            return jsonify(error="Payment not yet confirmed"), 409

        cursor.execute("""
            UPDATE money_donations
            SET payment_id = %s, status = 'paid'
            WHERE id = %s
        """, (payment["id"], row["id"]))
        conn.commit()
        return jsonify(ok=True)
    except Exception:
        conn.rollback()
        app.logger.exception("Donation verification failed")
        return jsonify(error="Could not verify payment"), 400
    finally:
        close_db(cursor, conn)
if __name__ == '__main__':
    app.run(debug=False)
