
from flask import Flask, render_template, jsonify
import json

app = Flask(__name__)

@app.route('/')
def dashboard():
    with open('alerts.log', 'r') as f:
        alerts = f.readlines()[-20:]
    return render_template('dashboard.html', alerts=alerts)

@app.route('/api/alerts')
def api_alerts():
    with open('alerts.log', 'r') as f:
        alerts = [line.strip() for line in f.readlines()[-50:]]
    return jsonify({"alerts": alerts})

if __name__ == '__main__':
    app.run(debug=True, port=5000)