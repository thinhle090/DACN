# app.py
import os
import time
import uuid
from flask import Flask, request, render_template, jsonify, send_from_directory
from flask_cors import CORS
from analyzer import APKAnalyzer
from threading import Thread

UPLOAD_FOLDER = os.path.join(os.getcwd(), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
CORS(app)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Global in-memory status store (simple). For production use persistent store.
TASKS = {}

# Config for sandbox integration (optional)
SANDBOX_ENABLED = False
SANDBOX_API_URL = "http://localhost:8000/api/submit"  # example

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "no file"}), 400
    # save
    uid = str(uuid.uuid4())
    filename = f"{uid}_{f.filename}"
    path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    f.save(path)

    # initialize task record
    TASKS[uid] = {
        "filename": f.filename,
        "saved_path": path,
        "start_time": time.time(),
        "status": [],
        "completed_steps": 0,
        "total_steps": 9,  # we have 9 top-level steps
        "result": None
    }

    # run analysis in background thread (non-blocking)
    def run_task(task_id, apk_path):
        analyzer = APKAnalyzer(task_id=task_id, task_record=TASKS[task_id], sandbox_enabled=SANDBOX_ENABLED, sandbox_api=SANDBOX_API_URL)
        try:
            res = analyzer.run(apk_path)
            TASKS[task_id]["result"] = res
        except Exception as e:
            TASKS[task_id]["status"].append({"step": "error", "msg": str(e)})
        finally:
            TASKS[task_id]["end_time"] = time.time()

    t = Thread(target=run_task, args=(uid, path), daemon=True)
    t.start()

    return jsonify({"task_id": uid}), 202

@app.route("/status/<task_id>")
def status(task_id):
    task = TASKS.get(task_id)
    if not task:
        return jsonify({"error": "not found"}), 404
    # compute elapsed
    now = time.time()
    elapsed = now - task.get("start_time", now)
    return jsonify({
        "task_id": task_id,
        "filename": task["filename"],
        "status": task["status"],
        "completed_steps": task["completed_steps"],
        "total_steps": task["total_steps"],
        "elapsed_seconds": elapsed,
        "result": task.get("result")
    })

@app.route("/download/<task_id>")
def download(task_id):
    task = TASKS.get(task_id)
    if not task:
        return "Not found", 404
    return send_from_directory(app.config['UPLOAD_FOLDER'], os.path.basename(task["saved_path"]), as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
