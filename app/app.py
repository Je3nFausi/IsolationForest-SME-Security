from flask import Flask, render_template, request, redirect, url_for, flash, session, Response
import sys
from pathlib import Path
import psycopg2
import csv
import io
import subprocess
import os

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from database.db import get_connection

app = Flask(__name__, 
            template_folder=str(PROJECT_ROOT / 'app' / 'templates'),
            static_folder=str(PROJECT_ROOT / 'app' / 'static'))
app.secret_key = "bi-safe-secret-key"

producer_process = None
retrain_process = None

# ==========================================
# AUTHENTICATION ROUTES
# ==========================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE LOWER(email) = LOWER(%s)", (email,))
            user = cur.fetchone()
        conn.close()

        if user and user['password'] == password:
            session['user'] = {
                'id': user['id'], 
                'name': user['name'], 
                'role': user['role'], 
                'email': user['email'],
                'sme_type': user.get('sme_type', '')
            }
            if user['role'] == 'owner':
                return redirect(url_for('owner_dashboard'))
            else:
                return redirect(url_for('admin_dashboard'))
        else:
            flash("Invalid email or password. Please try again.", "error")
            
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        role = request.form.get("role")
        name = request.form.get("name")
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone")
        sme_type = request.form.get("sme_type")
        password = request.form.get("password")
        
        conn = get_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO users (role, name, email, phone, sme_type, password)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (role, name, email, phone, sme_type, password))
            conn.commit()
            flash("Account created! Please log in.", "success")
            return redirect(url_for("login"))
        
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            app.logger.warning("Duplicate email registration blocked: %s", email)
            flash("Email already exists. Please log in.", "error")
        except Exception as e:
            conn.rollback()
            print(f"\n--- DATABASE ERROR ---\n{str(e)}\n----------------------\n")
            flash(f"Registration failed.", "error")
        finally:
            conn.close()
            
    return render_template("register.html")

@app.route("/logout")
def logout():
    session.pop('user', None)
    return redirect(url_for("login"))

# ==========================================
# SME OWNER ROUTES
# ==========================================
@app.route("/")
def owner_dashboard():
    global producer_process
    if 'user' not in session or session['user']['role'] != 'owner':
        return redirect(url_for('login'))
        
    is_monitoring = producer_process is not None and producer_process.poll() is None
        
    severity_data = {}
    timeline_labels = ['No Data']
    timeline_data = [0]
    scatter_data = [{"x": 0, "y": 0}]
    threat_data = [{"threat_type": "No Threats", "count": 1}]
    alerts = []
    total_alerts = 0
    security_score = 100

    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT a.id, a.event_id, a.severity, a.recommendation, a.created_at, p.score 
                FROM alerts a
                JOIN predictions p ON a.prediction_id = p.id
                LEFT JOIN feedback f ON a.id = f.alert_id
                WHERE f.id IS NULL
                ORDER BY a.created_at DESC
                LIMIT 5;
            """)
            alerts = cur.fetchall()
            
            cur.execute("""
                SELECT COUNT(*) FROM alerts a
                LEFT JOIN feedback f ON a.id = f.alert_id
                WHERE f.id IS NULL
            """)
            total_alerts = cur.fetchone()['count']

            cur.execute("""
                SELECT COUNT(*) FROM (
                    SELECT is_anomaly FROM predictions ORDER BY id DESC LIMIT 50
                ) AS recent_preds WHERE is_anomaly = true
            """)
            recent_anomalies = cur.fetchone()['count']
            security_score = max(0, 100 - (recent_anomalies * 2))

            cur.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")
            for row in cur.fetchall():
                severity_data[row['severity']] = row['count']
            
            cur.execute("""
                SELECT TO_CHAR(timestamp, 'Dy') as day, COUNT(*) as count 
                FROM predictions 
                WHERE is_anomaly = true AND timestamp >= NOW() - INTERVAL '7 days'
                GROUP BY TO_CHAR(timestamp, 'Dy'), DATE(timestamp) 
                ORDER BY DATE(timestamp) ASC
            """)
            timeline_rows = cur.fetchall()
            if timeline_rows:
                timeline_labels = [row['day'] for row in timeline_rows]
                timeline_data = [row['count'] for row in timeline_rows]

            cur.execute("SELECT score FROM predictions WHERE is_anomaly = true ORDER BY id DESC LIMIT 20")
            scatter_rows = cur.fetchall()
            if scatter_rows:
                scatter_data = [{"x": i+1, "y": float(row['score'])} for i, row in enumerate(scatter_rows)]

            # UPDATED Chart 4 Query
            cur.execute("""
                SELECT 
                    CASE 
                        WHEN recommendation ILIKE '%exfiltration%' THEN 'Data Theft'
                        WHEN recommendation ILIKE '%DDoS%' THEN 'Network Attack'
                        WHEN recommendation ILIKE '%scanning%' THEN 'Reconnaissance'
                        ELSE 'Other / Minor'
                    END as threat_type,
                    COUNT(*) as count
                FROM alerts 
                GROUP BY threat_type
            """)
            threat_rows = cur.fetchall()
            if threat_rows:
                threat_data = threat_rows
                
    except Exception as e:
        print(f"Error loading dashboard data: {e}")
    finally:
        conn.close()
        
    return render_template(
        "owner_dashboard.html", 
        user=session['user'], 
        alerts=alerts, 
        total_alerts=total_alerts, 
        score=security_score, 
        is_monitoring=is_monitoring,
        severity_data=severity_data,
        timeline_labels=timeline_labels,
        timeline_data=timeline_data,
        scatter_data=scatter_data,
        threat_data=threat_data
    )

@app.route("/alerts")
def alerts_page():
    if 'user' not in session or session['user']['role'] != 'owner':
        return redirect(url_for('login'))
        
    conn = get_connection()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT a.id, a.event_id, a.severity, a.recommendation, a.created_at, p.score 
            FROM alerts a
            JOIN predictions p ON a.prediction_id = p.id
            LEFT JOIN feedback f ON a.id = f.alert_id
            WHERE f.id IS NULL
            ORDER BY a.created_at DESC
        """)
        alerts = cur.fetchall()
    conn.close()
    
    return render_template("alerts.html", user=session['user'], alerts=alerts)

@app.route("/connect_network", methods=["POST"])
def connect_network():
    global producer_process
    if 'user' not in session: return redirect(url_for('login'))
    
    subnet = request.form.get("subnet")
    
    if producer_process is None or producer_process.poll() is not None:
        producer_path = os.path.join(PROJECT_ROOT, "ml_pipeline", "producer.py")
        
        cmd = [
            sys.executable, 
            producer_path, 
            "--rate", "2", 
            "--anomaly-rate", "0.1",
            "--max-events", "0"
        ]
        
        creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0
        producer_process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags
        )
        flash(f"Successfully connected to network {subnet}! Monitoring started.", "success")
    else:
        flash(f"Network {subnet} is already being monitored.", "info")
        
    return redirect(url_for("owner_dashboard"))

@app.route("/disconnect_network", methods=["POST"])
def disconnect_network():
    global producer_process
    if 'user' not in session: return redirect(url_for('login'))
    
    if producer_process is not None and producer_process.poll() is None:
        if os.name == 'nt':
            subprocess.call(['taskkill', '/F', '/T', '/PID', str(producer_process.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            producer_process.terminate()
        producer_process = None
        flash("Network monitoring stopped.", "success")
    else:
        flash("No network is currently being monitored.", "error")
        
    return redirect(url_for("owner_dashboard"))

@app.route("/feedback", methods=["POST"])
def handle_feedback():
    alert_id = request.form.get("alert_id")
    is_correct = request.form.get("is_correct") == "true"
    if alert_id:
        from scripts.feedback_db import submit_feedback
        submit_feedback(int(alert_id), is_correct)
        flash("Threat analysis recorded successfully.", "success")
    return redirect(request.referrer or url_for("owner_dashboard"))

@app.route("/model_feedback", methods=["POST"])
def model_feedback():
    if 'user' not in session: return redirect(url_for('login'))
    
    rating = request.form.get("rating")
    comment = request.form.get("comment")
    
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO feedback (user_id, comments, is_correct)
                VALUES (%s, %s, NULL)
            """, (session['user']['id'], f"[{rating}] {comment}"))
        conn.commit()
        flash("Thank you! Your feedback was submitted successfully.", "success")
    except Exception as e:
        conn.rollback()
        print(f"Feedback Error: {e}")
        flash("Could not save feedback.", "error")
    finally:
        conn.close()
        
    return redirect(url_for("owner_dashboard"))

@app.route("/reports")
def reports():
    if 'user' not in session: return redirect(url_for('login'))
    return render_template("reports.html")

@app.route("/download_report")
def download_report():
    if 'user' not in session: return redirect(url_for('login'))
    
    conn = get_connection()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT a.event_id, a.severity, a.recommendation, a.created_at, p.score, p.is_anomaly 
            FROM alerts a
            JOIN predictions p ON a.prediction_id = p.id
            ORDER BY a.created_at DESC
        """)
        alerts = cur.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Event ID', 'Severity', 'Recommendation', 'Date', 'Anomaly Score', 'Is Anomaly'])
    
    for alert in alerts:
        writer.writerow([
            alert['event_id'], 
            alert['severity'], 
            alert['recommendation'], 
            alert['created_at'].strftime('%Y-%m-%d %H:%M'),
            round(alert['score'], 4),
            alert['is_anomaly']
        ])
        
    output.seek(0)
    
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=bi_safe_security_report.csv"}
    )

@app.route("/settings")
def settings():
    if 'user' not in session: return redirect(url_for('login'))
    return render_template("settings.html")

# ==========================================
# SYSTEM ADMIN ROUTES
# ==========================================
@app.route("/admin")
def admin_dashboard():
    if 'user' not in session or session['user']['role'] != 'admin':
        return redirect(url_for('login'))
        
    conn = get_connection()
    drift_labels = []
    drift_data = []
    
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT p.is_anomaly, p.ground_truth FROM alerts a JOIN predictions p ON a.prediction_id = p.id")
            rows = cur.fetchall()
            tp = sum(1 for r in rows if r['is_anomaly'] and r['ground_truth'] == 'anomaly')
            fp = sum(1 for r in rows if r['is_anomaly'] and r['ground_truth'] == 'normal')
            fn = sum(1 for r in rows if not r['is_anomaly'] and r['ground_truth'] == 'anomaly')
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0

            cur.execute("""
                SELECT is_anomaly, ground_truth 
                FROM predictions 
                ORDER BY id DESC 
                LIMIT 500
            """)
            recent_preds = cur.fetchall()
            recent_preds.reverse()
            
            batches = [recent_preds[i:i + 100] for i in range(0, len(recent_preds), 100)]
            
            for i, batch in enumerate(batches):
                b_tp = sum(1 for r in batch if r['is_anomaly'] and r['ground_truth'] == 'anomaly')
                b_fp = sum(1 for r in batch if r['is_anomaly'] and r['ground_truth'] == 'normal')
                b_fn = sum(1 for r in batch if not r['is_anomaly'] and r['ground_truth'] == 'anomaly')
                
                b_p = b_tp / (b_tp + b_fp) if (b_tp + b_fp) > 0 else 0
                b_r = b_tp / (b_tp + b_fn) if (b_tp + b_fn) > 0 else 0
                b_f1 = 2 * (b_p * b_r) / (b_p + b_r) if (b_p + b_r) > 0 else 0
                
                drift_labels.append(f"Batch {i+1}")
                drift_data.append(round(b_f1, 3))

    finally:
        conn.close()
        
    if not drift_data:
        drift_labels = ['No Data']
        drift_data = [0]
        
    return render_template("admin_dashboard.html", user=session['user'], precision=precision*100, recall=recall*100, tp=tp, fp=fp, fn=fn, drift_labels=drift_labels, drift_data=drift_data)

@app.route("/admin/producer")
def admin_producer():
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    return render_template("admin_producer.html")

@app.route("/admin/users")
def admin_users():
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    conn = get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT id, name, email, role, sme_type, phone FROM users ORDER BY id DESC")
        users = cur.fetchall()
    conn.close()
    
    return render_template("admin_users.html", users=users)

@app.route("/admin/feedback")
def admin_feedback():
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    conn = get_connection()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT f.id, f.comments, f.submitted_at, u.name, u.sme_type
            FROM feedback f
            LEFT JOIN users u ON f.user_id = u.id
            WHERE f.is_correct IS NULL
            ORDER BY f.submitted_at DESC
        """)
        feedbacks = cur.fetchall()
    conn.close()
    
    return render_template("admin_feedback.html", feedbacks=feedbacks)

@app.route("/admin/users/add", methods=["POST"])
def add_user():
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    name = request.form.get("name")
    email = request.form.get("email")
    role = request.form.get("role")
    phone = request.form.get("phone")
    sme_type = request.form.get("sme_type")
    password = request.form.get("password")
    
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO users (name, email, role, phone, sme_type, password)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (name, email, role, phone, sme_type, password))
        conn.commit()
        flash("User added successfully.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error adding user: {str(e)}", "error")
    finally:
        conn.close()
        
    return redirect(url_for("admin_users"))

@app.route("/admin/users/edit/<int:user_id>", methods=["POST"])
def edit_user(user_id):
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    name = request.form.get("name")
    email = request.form.get("email")
    role = request.form.get("role")
    phone = request.form.get("phone")
    sme_type = request.form.get("sme_type")
    
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE users 
                SET name=%s, email=%s, role=%s, phone=%s, sme_type=%s
                WHERE id=%s
            """, (name, email, role, phone, sme_type, user_id))
        conn.commit()
        flash("User updated successfully.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error updating user: {str(e)}", "error")
    finally:
        conn.close()
        
    return redirect(url_for("admin_users"))

@app.route("/admin/users/delete/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    if user_id == session['user']['id']:
        flash("You cannot delete your own admin account.", "error")
        return redirect(url_for("admin_users"))
        
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
        conn.commit()
        flash("User deleted successfully.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error deleting user: {str(e)}", "error")
    finally:
        conn.close()
        
    return redirect(url_for("admin_users"))

# ==========================================
# PRODUCER CONTROL ROUTES
# ==========================================
@app.route("/admin/producer/start", methods=["POST"])
def start_producer():
    global producer_process
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    if producer_process is None or producer_process.poll() is not None:
        producer_path = os.path.join(PROJECT_ROOT, "ml_pipeline", "producer.py")
        
        cmd = [
            sys.executable, 
            producer_path, 
            "--rate", "2", 
            "--anomaly-rate", "0.1",
            "--max-events", "0"
        ]
        
        creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0
        
        producer_process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags
        )
        flash("Producer started successfully! Traffic is now streaming to Kafka.", "success")
    else:
        flash("Producer is already running.", "error")
        
    return redirect(url_for("admin_producer"))

@app.route("/admin/producer/stop", methods=["POST"])
def stop_producer():
    global producer_process
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    if producer_process is not None and producer_process.poll() is None:
        if os.name == 'nt':
            subprocess.call(['taskkill', '/F', '/T', '/PID', str(producer_process.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            producer_process.terminate()
            
        producer_process = None
        flash("Producer stopped successfully.", "success")
    else:
        flash("Producer is not running.", "error")
        
    return redirect(url_for("admin_producer"))

@app.route("/admin/producer/status")
def producer_status():
    global producer_process
    is_running = producer_process is not None and producer_process.poll() is None
    return {"status": "running" if is_running else "stopped"}

# ==========================================
# MODEL RETRAIN ROUTES
# ==========================================
@app.route("/admin/model/retrain", methods=["POST"])
def retrain_model():
    global retrain_process
    if 'user' not in session or session['user']['role'] != 'admin': return redirect(url_for('login'))
    
    if retrain_process is not None and retrain_process.poll() is None:
        flash("Model retraining is already in progress.", "error")
        return redirect(url_for("admin_feedback"))
        
    train_script = os.path.join(PROJECT_ROOT, "ml_pipeline", "train_model.py")
    
    cmd = [sys.executable, train_script]
    creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0
    
    retrain_process = subprocess.Popen(
        cmd,
        creationflags=creation_flags
    )
    
    flash("Model retraining started! This may take a few minutes. Check the terminal for logs.", "success")
    return redirect(url_for("admin_feedback"))

@app.route("/admin/model/status")
def model_status():
    global retrain_process
    if retrain_process is None:
        return {"status": "idle"}
    elif retrain_process.poll() is None:
        return {"status": "training"}
    else:
        return {"status": "completed"}

if __name__ == "__main__":
    app.run(debug=True, port=5000)