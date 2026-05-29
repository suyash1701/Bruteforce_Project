# app.py
import re
import csv
import io
from collections import defaultdict
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, make_response, flash
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch

app = Flask(__name__)
app.secret_key = 'supersecretkeyforlogmonitoring2026'

# Threshold for repeated IP detection (brute-force alert)
ALERT_THRESHOLD = 5

# Suspicious usernames list
SUSPICIOUS_USERNAMES = {"admin", "root", "test", "guest", "user", "administrator", "support", "Admin", "oracle", "ftp"}

# Keywords indicating failed login attempts
FAILED_KEYWORDS = [
    "Failed password",
    "authentication failure",
    "login failed",
    "Invalid password",
    "FAILED LOGIN",
    "Authentication failed",
    "bad password",
    "failed login"
]

# Store the latest analysis result globally (simplified for single-user demo)
current_analysis = None

def extract_ip(text):
    """Extract IPv4 address from text."""
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    match = re.search(ip_pattern, text)
    return match.group(0) if match else None

def extract_username(text):
    """Extract username from log line using multiple patterns."""
    patterns = [
        r'for (?:invalid user )?(\S+?)(?: from|$)',
        r'user=(\S+)',
        r'invalid user (\S+)',
        r'user (\S+) from',
        r'username[= ](\S+)'
    ]
    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            username = match.group(1).strip()
            # Remove trailing punctuation if any
            username = re.sub(r'[,;:]$', '', username)
            return username
    return None

def extract_timestamp(text):
    """Extract timestamp from common log formats."""
    patterns = [
        r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}',
        r'\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}',
        r'\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}',
        r'\d{1,2}/\d{1,2}/\d{2,4}\s+\d{2}:\d{2}:\d{2}'
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(0)
    return "Unknown timestamp"

def analyze_log(file_content):
    """Parse log file content and return analysis results."""
    lines = file_content.decode('utf-8', errors='ignore').splitlines()
    
    ip_failed_counts = defaultdict(int)
    failed_attempts = []  # List of dicts for CSV
    suspicious_usernames_set = set()
    suspicious_attempts_count = 0
    
    for line in lines:
        # Check if line indicates a failed login attempt
        is_failed = any(keyword.lower() in line.lower() for keyword in FAILED_KEYWORDS)
        if not is_failed:
            continue
        
        ip = extract_ip(line)
        if not ip:
            continue  # Skip if no IP found
        
        username = extract_username(line)
        if username is None:
            username = "unknown"
        
        timestamp = extract_timestamp(line)
        
        # Count failed attempt per IP
        ip_failed_counts[ip] += 1
        
        # Check for suspicious username
        is_suspicious = username.lower() in SUSPICIOUS_USERNAMES
        if is_suspicious:
            suspicious_usernames_set.add(username)
            suspicious_attempts_count += 1
        
        # Store record
        failed_attempts.append({
            'timestamp': timestamp,
            'ip': ip,
            'username': username,
            'suspicious': is_suspicious
        })
    
    # Prepare alert IPs (IPs exceeding threshold)
    alert_ips = {ip: count for ip, count in ip_failed_counts.items() if count >= ALERT_THRESHOLD}
    
    # Determine risk level based on maximum attempts from any single IP
    max_attempts = max(ip_failed_counts.values()) if ip_failed_counts else 0
    if max_attempts < 5:
        risk_level = "Low"
        risk_color = "success"
    elif 5 <= max_attempts <= 14:
        risk_level = "Medium"
        risk_color = "warning"
    else:
        risk_level = "High"
        risk_color = "danger"
    
    # Sort IPs by failed count for top list
    sorted_ips = sorted(ip_failed_counts.items(), key=lambda x: x[1], reverse=True)
    top_ips = sorted_ips[:10]  # Top 10 offending IPs
    
    analysis = {
        'total_failed': len(failed_attempts),
        'ip_counts': dict(ip_failed_counts),
        'top_ips': top_ips,
        'suspicious_usernames': list(suspicious_usernames_set),
        'suspicious_attempts_count': suspicious_attempts_count,
        'alert_ips': alert_ips,
        'risk_level': risk_level,
        'risk_color': risk_color,
        'max_attempts': max_attempts,
        'failed_attempts': failed_attempts,
        'threshold': ALERT_THRESHOLD
    }
    return analysis

def generate_csv_report(analysis):
    """Generate CSV report from analysis data."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Timestamp', 'IP Address', 'Username', 'Suspicious'])
    
    for attempt in analysis['failed_attempts']:
        writer.writerow([
            attempt['timestamp'],
            attempt['ip'],
            attempt['username'],
            'Yes' if attempt['suspicious'] else 'No'
        ])
    
    return output.getvalue()

def generate_pdf_report(analysis):
    """Generate PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, topMargin=0.5*inch, bottomMargin=0.5*inch)
    styles = getSampleStyleSheet()
    title_style = styles['Title']
    heading_style = styles['Heading2']
    normal_style = styles['Normal']
    
    story = []
    
    # Title
    story.append(Paragraph("Brute-Force Detection System Report", title_style))
    story.append(Spacer(1, 0.25*inch))
    story.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal_style))
    story.append(Spacer(1, 0.2*inch))
    
    # Summary
    story.append(Paragraph("Attack Summary", heading_style))
    story.append(Spacer(1, 0.1*inch))
    summary_data = [
        ["Total Failed Attempts", str(analysis['total_failed'])],
        ["Suspicious Username Attempts", str(analysis['suspicious_attempts_count'])],
        ["Unique Suspicious Usernames", ", ".join(analysis['suspicious_usernames']) if analysis['suspicious_usernames'] else "None"],
        ["Risk Level", analysis['risk_level']],
        ["Maximum Attempts from Single IP", str(analysis['max_attempts'])],
        ["Alert Threshold", f"{analysis['threshold']} failed attempts/IP"],
        ["Alert Triggered", "Yes" if analysis['alert_ips'] else "No"]
    ]
    summary_table = Table(summary_data, colWidths=[2.5*inch, 3*inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 0.2*inch))
    
    # Alert IPs
    story.append(Paragraph("Alert: Repeated Failed Attempts (Brute-Force Suspects)", heading_style))
    if analysis['alert_ips']:
        alert_data = [["IP Address", "Failed Attempt Count"]]
        for ip, count in analysis['alert_ips'].items():
            alert_data.append([ip, str(count)])
        alert_table = Table(alert_data, colWidths=[2.5*inch, 2*inch])
        alert_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.red),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(alert_table)
    else:
        story.append(Paragraph("No IP addresses exceeded the threshold.", normal_style))
    story.append(Spacer(1, 0.2*inch))
    
    # Top Offending IPs
    story.append(Paragraph("Top Offending IP Addresses", heading_style))
    top_ip_data = [["IP Address", "Failed Attempt Count"]]
    for ip, count in analysis['top_ips'][:10]:
        top_ip_data.append([ip, str(count)])
    top_ip_table = Table(top_ip_data, colWidths=[2.5*inch, 2*inch])
    top_ip_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.lightblue),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
    ]))
    story.append(top_ip_table)
    
    doc.build(story)
    buffer.seek(0)
    return buffer

@app.route('/', methods=['GET', 'POST'])
def upload():
    global current_analysis
    if request.method == 'POST':
        file = request.files.get('logfile')
        if not file or file.filename == '':
            flash('Please select a log file to upload.', 'danger')
            return redirect(request.url)
        
        if not (file.filename.endswith('.log') or file.filename.endswith('.txt')):
            flash('Please upload a .log or .txt file.', 'warning')
            return redirect(request.url)
        
        try:
            content = file.read()
            analysis = analyze_log(content)
            current_analysis = analysis
            flash('Log file analyzed successfully!', 'success')
            return redirect(url_for('dashboard'))
        except Exception as e:
            flash(f'Error analyzing log file: {str(e)}', 'danger')
            return redirect(request.url)
    
    return render_template('upload.html')

@app.route('/dashboard')
def dashboard():
    global current_analysis
    if current_analysis is None:
        flash('No analysis found. Please upload a log file first.', 'info')
        return redirect(url_for('upload'))
    
    return render_template('dashboard.html', analysis=current_analysis)

@app.route('/download/csv')
def download_csv():
    global current_analysis
    if current_analysis is None:
        flash('No analysis available. Upload a log file first.', 'danger')
        return redirect(url_for('upload'))
    
    csv_data = generate_csv_report(current_analysis)
    response = make_response(csv_data)
    response.headers['Content-Disposition'] = 'attachment; filename=brute_force_report.csv'
    response.headers['Content-Type'] = 'text/csv'
    return response

@app.route('/download/pdf')
def download_pdf():
    global current_analysis
    if current_analysis is None:
        flash('No analysis available. Upload a log file first.', 'danger')
        return redirect(url_for('upload'))
    
    pdf_buffer = generate_pdf_report(current_analysis)
    response = make_response(pdf_buffer.getvalue())
    response.headers['Content-Disposition'] = 'attachment; filename=brute_force_report.pdf'
    response.headers['Content-Type'] = 'application/pdf'
    return response

@app.route('/reset')
def reset():
    global current_analysis
    current_analysis = None
    flash('Analysis cleared. You can upload a new log file.', 'info')
    return redirect(url_for('upload'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)