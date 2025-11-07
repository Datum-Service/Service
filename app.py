import json
import time
from flask import Flask, jsonify, render_template, request, redirect, url_for, flash, session
from flask_mail import Mail, Message
import firebase_admin
from firebase_admin import credentials, firestore, auth
from datetime import datetime, timedelta, timezone
from functools import wraps
from dotenv import load_dotenv
import os
import requests


# -----------------------------
# Firebase Initialization
# -----------------------------
load_dotenv()  # Load environment variables from the .env file

FIREBASE_CREDENTIALS_PATH = os.getenv("FIREBASE_CREDENTIALS_PATH")
FIREBASE_API_KEY = os.getenv("FIREBASE_API_KEY")
FIREBASE_SIGNIN_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={FIREBASE_API_KEY}"

# Initialize Firebase Admin SDK
try:
    firebase_app = firebase_admin.get_app()
    print("✅ Firebase Admin already initialized.")
except ValueError:
    # Load credentials from environment variable (JSON string)
    firebase_creds_json = os.getenv("FIREBASE_CREDENTIALS_JSON")
    if not firebase_creds_json:
        raise RuntimeError("Missing FIREBASE_CREDENTIALS_JSON environment variable")

    cred_dict = json.loads(firebase_creds_json)
    cred = credentials.Certificate(cred_dict)
    firebase_app = firebase_admin.initialize_app(cred)
    print("✅ Firebase Admin initialized successfully.")


# Firestore reference
db = firestore.client(firebase_app)
calls_ref = db.collection('calls')
engineers_ref = db.collection('Engineers')
machines_ref = db.collection('Machines')

# -----------------------------
# Flask & Environment Setup
# -----------------------------
app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'supersecretkey')  # Default to 'supersecretkey' if not found in .env
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True for HTTPS

# Mail configuration
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS') == 'True'
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER')
mail = Mail(app)

# -----------------------------
# Timeout
# -----------------------------

SESSION_TIMEOUT = 300
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=15)

# -----------------------------
# Helpers
# -----------------------------

def set_user_role(uid, role):
    """Set custom role for a user."""
    try:
        auth.set_custom_user_claims(uid, {'role': role})
        print(f"User {uid} role updated to {role}")
    except Exception as e:
        print(f"Error updating role for user {uid}: {e}")

def login_required(allowed_roles=None):
    """
    Decorator for routes.
    - allowed_roles: list of roles allowed to access the route. None = any logged-in user.
    """
    def decorator(f):
        @wraps(f)  # ✅ This preserves f's name and metadata
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                flash("Please log in first.", "warning")
                return redirect(url_for('login_page'))
            
            last_activity = session.get('last_activity')
            if last_activity:
                current_time = time.time()
                if current_time - last_activity > SESSION_TIMEOUT:
                    # Session has expired due to inactivity, log the user out
                    flash("Session expired due to inactivity. Please log in again.", "warning")
                    session.clear()  # Clear the session data
                    return redirect(url_for('login_page'))
            session['last_activity'] = time.time()

            if allowed_roles:
                user_role = session.get('role')
                if user_role not in allowed_roles:
                    flash("You do not have permission to access this page.", "danger")
                    return redirect(url_for('index'))

            return f(*args, **kwargs)
        return decorated_function
    return decorator

def firebase_login(email, password):
    """Log in the user with Firebase Authentication."""
    try:
        payload = {"email": email, "password": password, "returnSecureToken": True}
        response = requests.post(FIREBASE_SIGNIN_URL, json=payload)
        data = response.json()

        if 'idToken' in data:
            # Verify ID token and extract custom claims
            decoded_token = auth.verify_id_token(data['idToken'])
            role = decoded_token.get('role', 'engineer')  # default role = engineer
            return {'email': data['email'], 'role': role, 'idToken': data['idToken']}
        return {'error': data.get('error', {}).get('message', 'LOGIN_FAILED')}
    except Exception as e:
        return {'error': str(e)}

# -----------------------------
# Routes
# -----------------------------
@app.route('/')
@login_required()
def index():
    return render_template('index.html')

# --- Auth Routes ---
@app.route('/login', methods=['GET', 'POST'])
def login_page():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        result = firebase_login(email, password)

        if 'idToken' in result:
            session['user'] = result['email']
            session['role'] = result['role']
            session['last_activity'] = time.time()  # Set last activity time on login
            flash(f"Login successful! Role: {result['role']}", "success")
            return redirect(url_for('index'))
        else:
            firebase_error = result.get('error', 'LOGIN_FAILED')
            friendly_messages = {
                "EMAIL_NOT_FOUND": "Email not registered. Contact admin.",
                "INVALID_PASSWORD": "Incorrect password. Try again.",
                "USER_DISABLED": "This account has been disabled.",
                "LOGIN_FAILED": "Login failed. Please try again."
            }
            flash(friendly_messages.get(firebase_error, firebase_error), "danger")

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('role', None)
    flash("Logged out successfully.", "info")
    return redirect(url_for('login_page'))  # Corrected the route name here

# --- Role Management ---  
@app.route('/update_role/<uid>', methods=['GET', 'POST'])
@login_required(allowed_roles=['admin'])
def update_role(uid):
    if session.get('user') == uid:
        flash("You cannot update your own role.", "warning")
        return redirect(url_for('index'))

    # Fetch the current role from Firebase
    user_doc_ref = db.collection('user_roles').document(uid)
    user_doc = user_doc_ref.get()
    current_role = user_doc.to_dict().get('role', 'user') if user_doc.exists else 'user'
    
    if request.method == 'POST':
        new_role = request.form['role']
        # Update the role in Firestore using Firebase Admin SDK
        set_user_role(uid, new_role)  # This will set the custom claim in Firebase Auth
        flash(f"User's role updated to {new_role}. Please log out and log in again to apply the changes.", "success")
        return redirect(url_for('index'))
    
    return render_template('update_role.html', user_id=uid, user_role=current_role)


@app.route('/search_user', methods=['GET'])
@login_required(allowed_roles=['admin'])
def search_user():
    search_query = request.args.get('search_query', '').strip()
    users = []
    
    if search_query:
        try:
            # List users by email, paginated (using Firebase Auth's list_users method)
            user_list = auth.list_users()  # You may need to paginate if the list is long
            for user in user_list.users:
                if search_query.lower() in user.email.lower():
                    users.append({
                        'email': user.email,
                        'uid': user.uid
                    })
        except Exception as e:
            flash(f"Error searching for users: {e}", "danger")

    return render_template('search_user.html', users=users, search_query=search_query)


# --- Example of role-based route ---
@app.route('/admin_dashboard')
@login_required(allowed_roles=['admin'])
def admin_dashboard():
    return "Welcome Admin!"

@app.route('/engineer_dashboard')
@login_required(allowed_roles=['engineer'])
def engineer_dashboard():
    return "Welcome Engineer!"

# --- Engineers --- 
@app.route('/engineers')
@login_required()
def get_engineers():
    try:
        engineers = [e.to_dict() for e in engineers_ref.stream()]
        return jsonify(engineers)
    except Exception as e:
        app.logger.error(f"Error fetching engineers: {e}")
        return jsonify([])

# --- Calls --- 
@app.route('/calls')
@login_required()
def call_lists():
    try:
        calls = [{**doc.to_dict(), 'id': doc.id} for doc in calls_ref.stream()]
        return render_template('call_lists.html', calls=calls)
    except Exception as e:
        app.logger.error(f"Error fetching calls: {e}")
        return render_template('call_lists.html', calls=[])

@app.route('/add', methods=['GET', 'POST'])
@login_required(allowed_roles=['admin'])
def add_call():
    engineers = []
    try:
        for doc in engineers_ref.stream():
            data = doc.to_dict()
            engineers.append({
                'Engineer_ID': doc.id,
                'Engineer_Name': data.get('Engineer_Name', 'Unknown Engineer')
            })
    except Exception as e:
        app.logger.error(f"Error fetching engineers: {e}")

    if request.method == 'POST':
        _, message = process_call_form(request.form)
        flash(message, 'info')
        return redirect(url_for('index'))

    prefill_data = {
        'client': request.args.get('customer_name', ''),
        'machine_make': request.args.get('machine_make', ''),
        'machine_model': request.args.get('machine_model', ''),
        'machine_id': request.args.get('machine_id', ''),
        'address': request.args.get('address', ''),
    }
    return render_template('add_call.html', prefill=prefill_data, engineers=engineers)

@app.route('/edit/<id>', methods=['GET', 'POST'])
@login_required()
def edit_call(id):
    doc_ref = calls_ref.document(id)
    doc = doc_ref.get()
    if not doc.exists:
        flash("Call not found.", "warning")
        return redirect(url_for('call_lists'))

    if request.method == 'POST':
        updated_call = {
            'client': request.form['client'],
            'machine_make': request.form['machine_make'],
            'machine_model': request.form['machine_model'],
            'machine_id': request.form['machine_id'],
            'address': request.form['address'],
            'readings': {
                'black_and_white': int(request.form.get('black_and_white') or 0),
                'colour': int(request.form.get('colour') or 0),
                'total': int(request.form.get('total') or 0),
            },
            'description': request.form['description'],
            'status': request.form['status'],
            'assigned_engineer': request.form.get('assigned_engineer')
        }

        call_time = doc.to_dict().get('created_at')
        if call_time and not isinstance(call_time, datetime):
            call_time = call_time.to_datetime()
        if call_time:
            updated_call['priority'] = calculate_priority(call_time)

        try:
            doc_ref.update(updated_call)
            flash("Call updated successfully.", "success")
        except Exception as e:
            flash(f"Error updating call: {str(e)}", "danger")
        return redirect(url_for('call_lists'))

    return render_template('edit_call.html', call=doc.to_dict(), call_id=id)

@app.route('/add_customer', methods=['GET', 'POST'])
@login_required(allowed_roles=['admin'])
def add_customer():
    if request.method == 'POST':
        try:
            customer_data = {
                'Account_Number': request.form.get('Account_Number', ''),
                'Customer_Name': request.form.get('Customer_Name', ''),
                'Machine_ID': request.form.get('Machine_ID', ''),
                'Machine_Make': request.form.get('Machine_Make', ''),
                'Machine_Model': request.form.get('Machine_Model', ''),
                'Serial_Number': request.form.get('Serial_Number', ''),
                'Address_Line1': request.form.get('Address_Line_1', ''),
                'Address_Line2': request.form.get('Address_Line_2', ''),
                'Address_Line3': request.form.get('Address_Line_3', ''),
                'Postcode': request.form.get('Postcode', ''),
                'Mono_Rate': request.form.get('Mono_Rate', ''),
                'Colour_Rate': request.form.get('Colour_Rate', ''),
                'Mono_Start_Reading': request.form.get('Mono_Start_Reading', ''),
                'Colour_Start_Reading': request.form.get('Colour_Start_Reading', ''),
            }
            new_doc_ref = machines_ref.add(customer_data)[1]
            new_doc_ref.update({'id': new_doc_ref.id})
            return redirect(url_for('index'))
        except Exception as e:
            return f"Error adding customer: {e}"

    return render_template('add_customer.html')

@app.route('/customers/search')
@login_required()
def search_customers():
    query = request.args.get('query', '').strip()
    if not query:
        return render_template('search_results.html', customers=[], query=query)

    try:
        results = db.collection('Machines') \
            .order_by('Customer_Name') \
            .where('Customer_Name', '>=', query) \
            .where('Customer_Name', '<=', query + '\uf8ff') \
            .stream()

        customers = []
        for doc in results:
            data = doc.to_dict()

            # Combine address fields into a single formatted string
            address_parts = [
                data.get('Address_Line_1', ''),
                data.get('Address_Line_2', ''),
                data.get('Address_Line_3', ''),
                data.get('Postcode', '')
            ]
            full_address = ", ".join(part for part in address_parts if part)

            # Pick the fields you want to send to the template
            customer_info = {
                'id': doc.id,
                'Customer_Name': data.get('Customer_Name', ''),
                'Machine_ID': data.get('Machine_ID', ''),
                'Machine_Make': data.get('Machine_Make', ''),
                'Machine_Model': data.get('Machine_Model', ''),
                'Address': full_address,
            }

            # Try to find an active call for this machine
            call_docs = calls_ref.where('machine_id', '==', data.get('Machine_ID')).stream()
            call_list = list(call_docs)
            if call_list:
                customer_info['call_id'] = call_list[0].id  # take first call
            else:
                customer_info['call_id'] = None

            customers.append(customer_info)

        return render_template('search_results.html', query=query, customers=customers)

    except Exception as e:
        print(f"Error fetching customers: {e}")
        return render_template('search_results.html', query=query, customers=[])


@app.route('/delete/<id>', methods=['POST'])
@login_required(allowed_roles=['admin'])
def delete_call(id):
    """Delete a call by its Firestore document ID."""
    try:
        doc_ref = calls_ref.document(id)
        doc = doc_ref.get()
        if doc.exists:
            doc_ref.delete()
            flash(f"✅ Call {id} deleted successfully.", "success")
        else:
            flash(f"⚠️ Call {id} not found.", "warning")
    except Exception as e:
        print(f"Error deleting call {id}: {e}")
        flash(f"❌ Error deleting call: {e}", "danger")

    return redirect(url_for('call_lists'))

@app.route('/billing')
@login_required(allowed_roles=['admin'])
def billing():
    return render_template('billing.html')

@app.route('/return_to_fit')
@login_required(allowed_roles=['admin'])
def return_to_fit():
    return render_template('return_to_fit.html')



if __name__ == "__main__":
    app.run(debug=True)
