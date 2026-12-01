import cv2
import numpy as np
import hashlib
import json
import time
import os
import threading
import uuid
from pathlib import Path
from flask import Flask, Response, render_template_string, send_file, request, jsonify

from blockchain.blockchain_service import register_video, verify_video

# =========================
# Configuration
# =========================
BASE_DIR = Path(__file__).resolve().parent
OUTPUT_VIDEO = BASE_DIR / "captured_stream.avi"
BLOCKCHAIN_RECORD_FILE = BASE_DIR / "blockchain_record.json"
INPUT_SHA_LOG_FILE = BASE_DIR / "input_sha_log.json"
OUTPUT_SHA_LOG_FILE = BASE_DIR / "output_sha_log.json"

DEFAULT_DURATION = 30
DEFAULT_PORT = 5000
TAMPER_EVERY_N_FRAMES = 5
SHOW_VISUAL_TAMPER_MARKER = True
TARGET_FPS = 20

# =========================
# Global state
# =========================
frame_lock = threading.Lock()
recording_lock = threading.Lock()
stream_frame = None
input_sha_log = {}
output_sha_log = {}
tampered_frames = []
frame_id = 0
duration = DEFAULT_DURATION
start_time = 0
is_recording = False
cap = None
out = None
last_recording_error = None

app = Flask(__name__)


# =========================
# Hashing functions
# =========================
def calculate_video_hash(filepath):
    """Return the SHA-256 hash of the complete video file."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as video_file:
        for chunk in iter(lambda: video_file.read(1024 * 1024), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def compute_sha256(data):
    return hashlib.sha256(
        np.array(data, dtype=np.int32).tobytes()
    ).hexdigest()


def compute_cryptograph_for_frame(frame, grid_size=3):
    """Create nine simple regional fingerprints for a frame."""
    try:
        h, w, _ = frame.shape
        grid_h = h // grid_size
        grid_w = w // grid_size
        cryptographs = []

        for gy in range(grid_size):
            for gx in range(grid_size):
                grid = frame[
                    gy * grid_h:(gy + 1) * grid_h,
                    gx * grid_w:(gx + 1) * grid_w
                ]
                cryptographs.append(int(np.sum(np.mean(grid, axis=(0, 1)))))

        return cryptographs
    except Exception as exc:
        print(f"Cryptograph error: {exc}")
        return []


# =========================
# Tampering techniques
# =========================
def subtle_pixel_shift(frame, fid):
    region = frame[100:120, 100:120].copy()
    if region.size:
        frame[100:120, 100:120] = np.roll(region, 1, axis=0)

    if SHOW_VISUAL_TAMPER_MARKER:
        cv2.putText(
            frame, f"T#{fid}", (100, 90),
            cv2.FONT_HERSHEY_SIMPLEX, 0.5, (0, 0, 255), 1
        )
    return frame


def lsb_tampering(frame, fid):
    frame[50:70, 50:70] ^= 1
    if SHOW_VISUAL_TAMPER_MARKER:
        cv2.rectangle(frame, (50, 50), (70, 70), (0, 0, 255), 1)
    return frame


tamper_patterns = [subtle_pixel_shift, lsb_tampering]


# =========================
# Dashboard
# =========================
@app.route("/")
def home():
    return render_template_string(r'''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureStream - Live Stream Authentication</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 20px;
            background: #f5f5f5;
            color: #333;
        }
        .container {
            max-width: 1050px;
            margin: 25px auto;
            background: #fff;
            padding: 26px;
            border-radius: 10px;
            box-shadow: 0 2px 12px rgba(0,0,0,.10);
        }
        h1 { color: #2c3e50; text-align: center; margin: 10px 0 28px; }
        h2 { color: #2c3e50; margin-top: 0; }
        .video-link {
            display: block;
            text-align: center;
            margin-bottom: 25px;
            font-size: 19px;
            color: #3498db;
            text-decoration: none;
        }
        .control-panel, .status-item {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 6px;
        }
        .control-panel { margin-bottom: 20px; }
        form { margin-bottom: 15px; }
        input[type=number] {
            padding: 9px;
            width: 75px;
            border: 1px solid #ccc;
            border-radius: 4px;
        }
        button {
            background: #3498db;
            color: white;
            border: 0;
            padding: 10px 16px;
            border-radius: 5px;
            cursor: pointer;
            margin: 4px 7px 4px 0;
        }
        button:hover { background: #2980b9; }
        button:disabled { background: #8baec5; cursor: wait; }
        .status-panel {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 14px;
            margin-top: 20px;
        }
        .status-item { min-width: 0; overflow-wrap: anywhere; }
        .status-item span { font-weight: bold; }
        .wide { margin-top: 14px; }
        .blockchain-panel { margin-top: 22px; border: 1px solid #dce3e8; }
        .result-line { margin: 10px 0; overflow-wrap: anywhere; }
        #blockchain-status { color: #666; }
        #tampered { color: green; }
        @media (max-width: 650px) {
            .status-panel { grid-template-columns: 1fr; }
            .container { padding: 16px; }
        }
    </style>
</head>
<body>
<div class="container">
    <h1>Live Stream Authentication</h1>
    <a href="/video" class="video-link" target="_blank">View Stream</a>

    <div class="control-panel">
        <form id="recording-form">
            Duration (seconds):
            <input type="number" id="duration" name="duration"
                   value="''' + str(DEFAULT_DURATION) + r'''" min="1" max="300">
            <button type="submit" id="record-button">Start Recording</button>
            <span id="recording-message" aria-live="polite"></span>
        </form>
        <button onclick="downloadSHA('input')">Input SHA</button>
        <button onclick="downloadSHA('output')">Output SHA</button>
        <button onclick="downloadVideo()">Download Video</button>
        <button id="verify-button" onclick="verifyBlockchain()">Verify Blockchain</button>
    </div>

    <div class="status-panel">
        <div class="status-item">Input SHA: <span id="input-sha">-</span></div>
        <div class="status-item">Output SHA: <span id="output-sha">-</span></div>
        <div class="status-item">Frame Count: <span id="frame-count">0</span></div>
        <div class="status-item">Recording: <span id="recording-status">No</span></div>
        <div class="status-item">Tampered: <span id="tampered">No</span></div>
        <div class="status-item">Elapsed: <span id="elapsed-time">0</span>s</div>
    </div>

    <div class="status-item wide">
        Tampered Frames: <span id="tampered-frames">None</span>
    </div>

    <div class="status-item blockchain-panel">
        <h2>Blockchain Verification</h2>
        <div class="result-line">Status: <span id="blockchain-status">Not verified yet</span></div>
        <div class="result-line">Recording ID: <span id="blockchain-recording-id">-</span></div>
        <div class="result-line">Transaction Hash: <span id="blockchain-transaction">-</span></div>
        <div class="result-line">Block Number: <span id="blockchain-block">-</span></div>
        <div class="result-line">Registered SHA-256: <span id="blockchain-original-hash">-</span></div>
        <div class="result-line">Current SHA-256: <span id="blockchain-current-hash">-</span></div>
        <div class="result-line">Frame tampering during recording: <span id="blockchain-frame-tampered">-</span></div>
    </div>
</div>

<script>
    async function update() {
        try {
            const response = await fetch('/get_sha_logs', { cache: 'no-store' });
            const data = await response.json();
            document.getElementById('input-sha').textContent = data.input_sha;
            document.getElementById('output-sha').textContent = data.output_sha;
            document.getElementById('frame-count').textContent = data.frame_count;
            document.getElementById('recording-status').textContent = data.is_recording ? 'Yes' : 'No';
            document.getElementById('elapsed-time').textContent = data.elapsed_time;

            const tamperedElem = document.getElementById('tampered');
            if (data.frame_tampered) {
                tamperedElem.textContent = 'YES';
                tamperedElem.style.color = 'red';
            } else {
                tamperedElem.textContent = 'NO';
                tamperedElem.style.color = 'green';
            }

            document.getElementById('tampered-frames').textContent =
                data.tampered_frames.length ? data.tampered_frames.join(', ') : 'None';
        } catch (error) {
            console.error('Could not refresh dashboard:', error);
        }
    }

    function downloadSHA(type) {
        window.location.href = '/download_sha_' + type;
    }

    function downloadVideo() {
        window.location.href = '/download_video';
    }

    document.getElementById('recording-form').addEventListener('submit', async function(event) {
        event.preventDefault();
        const message = document.getElementById('recording-message');
        const button = document.getElementById('record-button');
        button.disabled = true;
        message.textContent = 'Starting recording...';

        try {
            const formData = new FormData(this);
            const response = await fetch('/start_recording', { method: 'POST', body: formData });
            const data = await response.json();
            message.textContent = data.message || 'Request completed';
            if (!response.ok) message.style.color = 'red';
            else message.style.color = 'green';
        } catch (error) {
            message.textContent = 'Could not start recording: ' + error.message;
            message.style.color = 'red';
        } finally {
            setTimeout(() => { button.disabled = false; }, 1500);
        }
    });

    async function verifyBlockchain() {
        const button = document.getElementById('verify-button');
        const statusElem = document.getElementById('blockchain-status');
        button.disabled = true;
        statusElem.textContent = 'Verifying against blockchain...';
        statusElem.style.color = 'orange';

        try {
            const response = await fetch('/verify_blockchain', { cache: 'no-store' });
            const data = await response.json();

            if (data.status === 'verified') {
                statusElem.textContent = 'VERIFIED - Current video matches the blockchain record';
                statusElem.style.color = 'green';
            } else if (data.status === 'tampered') {
                statusElem.textContent = 'TAMPERED - Current video does not match the blockchain record';
                statusElem.style.color = 'red';
            } else {
                statusElem.textContent = data.message || data.status || 'Verification failed';
                statusElem.style.color = 'darkorange';
            }

            document.getElementById('blockchain-recording-id').textContent = data.recording_id || '-';
            document.getElementById('blockchain-transaction').textContent = data.transaction_hash || '-';
            document.getElementById('blockchain-block').textContent =
                data.block_number !== undefined && data.block_number !== null ? data.block_number : '-';
            document.getElementById('blockchain-original-hash').textContent = data.original_hash || '-';
            document.getElementById('blockchain-current-hash').textContent = data.current_hash || '-';
            document.getElementById('blockchain-frame-tampered').textContent =
                data.frame_tampered === undefined ? '-' : (data.frame_tampered ? 'YES' : 'NO');

            if (!response.ok && data.status === 'error') {
                console.error('Blockchain endpoint error:', data.message);
            }
        } catch (error) {
            statusElem.textContent = 'Verification error: ' + error.message;
            statusElem.style.color = 'red';
            console.error(error);
        } finally {
            button.disabled = false;
        }
    }

    update();
    setInterval(update, 500);
</script>
</body>
</html>
''')


# =========================
# Video stream endpoint
# =========================
@app.route('/video')
def video_feed():
    def generate():
        while True:
            with frame_lock:
                current_frame = None if stream_frame is None else stream_frame.copy()

            if current_frame is not None:
                success, jpeg = cv2.imencode('.jpg', current_frame)
                if success:
                    yield (
                        b'--frame\r\nContent-Type: image/jpeg\r\n\r\n'
                        + jpeg.tobytes() + b'\r\n'
                    )
            time.sleep(0.03)

    return Response(
        generate(),
        mimetype='multipart/x-mixed-replace; boundary=frame'
    )


# =========================
# Recording endpoints and worker
# =========================
@app.route('/start_recording', methods=['POST'])
def start_recording():
    global duration, last_recording_error

    try:
        requested_duration = int(request.form.get('duration', DEFAULT_DURATION))
        duration = max(1, min(requested_duration, 300))
    except (TypeError, ValueError):
        duration = DEFAULT_DURATION

    with recording_lock:
        if is_recording:
            return jsonify({'message': 'A recording is already in progress.'}), 409

        # Remove the previous record so it cannot accidentally be used to
        # verify a newly recorded video if its blockchain registration fails.
        if BLOCKCHAIN_RECORD_FILE.exists():
            BLOCKCHAIN_RECORD_FILE.unlink()

        last_recording_error = None
        worker = threading.Thread(target=record_stream, daemon=True)
        worker.start()

    return jsonify({'message': f'Recording started for {duration} seconds.'}), 200


def record_stream():
    global stream_frame, frame_id, input_sha_log, output_sha_log
    global tampered_frames, is_recording, cap, out, start_time, duration
    global last_recording_error

    is_recording = True
    cap = cv2.VideoCapture(0)
    width, height = 640, 480

    if cap.isOpened():
        ret, first_frame = cap.read()
        if not ret:
            cap.release()
            is_recording = False
            last_recording_error = 'Camera opened but no frame could be read.'
            print(last_recording_error)
            return
        height, width = first_frame.shape[:2]
        pending_frame = first_frame
    else:
        print('No camera detected - using test pattern.')
        pending_frame = np.zeros((height, width, 3), dtype=np.uint8)
        cv2.putText(
            pending_frame, 'TEST PATTERN', (150, height // 2),
            cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 255), 2
        )

    fourcc = cv2.VideoWriter_fourcc(*'XVID')
    out = cv2.VideoWriter(str(OUTPUT_VIDEO), fourcc, TARGET_FPS, (width, height))
    if not out.isOpened():
        if cap is not None and cap.isOpened():
            cap.release()
        is_recording = False
        last_recording_error = 'Could not create the output video file.'
        print(last_recording_error)
        return

    start_time = time.time()
    end_time = start_time + duration
    tampered_frames = []
    input_sha_log = {}
    output_sha_log = {}
    frame_id = 0

    try:
        while time.time() < end_time:
            frame_start_time = time.time()

            if cap.isOpened():
                if pending_frame is not None:
                    frame = pending_frame
                    pending_frame = None
                else:
                    ret, frame = cap.read()
                    if not ret:
                        print('Camera frame read failed; ending recording.')
                        break
            else:
                frame = pending_frame.copy()

            timestamp = time.strftime('%Y-%m-%d %H:%M:%S')

            input_frame = frame.copy()
            cv2.putText(
                input_frame, timestamp, (10, 30),
                cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2
            )
            input_crypto = compute_cryptograph_for_frame(input_frame)
            input_sha = compute_sha256(input_crypto)
            input_sha_log[frame_id] = {
                'sha256': input_sha,
                'timestamp': timestamp
            }

            output_frame = frame.copy()
            cv2.putText(
                output_frame, timestamp, (10, 30),
                cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2
            )

            if frame_id > 0 and frame_id % TAMPER_EVERY_N_FRAMES == 0:
                pattern_idx = (
                    frame_id // TAMPER_EVERY_N_FRAMES
                ) % len(tamper_patterns)
                output_frame = tamper_patterns[pattern_idx](
                    output_frame.copy(), frame_id
                )

            output_crypto = compute_cryptograph_for_frame(output_frame)
            output_sha = compute_sha256(output_crypto)
            output_sha_log[frame_id] = {
                'sha256': output_sha,
                'timestamp': timestamp
            }

            if input_sha != output_sha:
                tampered_frames.append(frame_id)
                cv2.putText(
                    output_frame, 'TAMPERED', (width - 200, 50),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 0, 255), 2
                )

            out.write(output_frame)

            with frame_lock:
                stream_frame = output_frame.copy()

            frame_id += 1
            processing_time = time.time() - frame_start_time
            target_frame_time = 1.0 / TARGET_FPS
            if processing_time < target_frame_time:
                time.sleep(target_frame_time - processing_time)

    except Exception as exc:
        last_recording_error = str(exc)
        print('Recording error:', exc)

    finally:
        if cap is not None and cap.isOpened():
            cap.release()
        if out is not None:
            out.release()
        is_recording = False

    print('Video recording completed. Starting blockchain registration...')

    try:
        if not OUTPUT_VIDEO.exists() or OUTPUT_VIDEO.stat().st_size == 0:
            raise RuntimeError('Recording file was not created or is empty.')

        recording_id = 'SS_' + uuid.uuid4().hex[:12]
        video_hash = calculate_video_hash(OUTPUT_VIDEO)
        print('Video SHA-256:', video_hash)

        # Register the final saved video file's hash. This anchors the file
        # as it exists after recording; later file modifications are detected
        # by /verify_blockchain.
        result = register_video(recording_id, video_hash)

        blockchain_data = {
            'recording_id': recording_id,
            'video_hash': video_hash,
            'transaction_hash': result['transaction_hash'],
            'block_number': result['block_number'],
            'frame_tampered': bool(tampered_frames),
            'tampered_frames': tampered_frames
        }

        with open(BLOCKCHAIN_RECORD_FILE, 'w', encoding='utf-8') as record_file:
            json.dump(blockchain_data, record_file, indent=4)

        print('Blockchain registration successful.')
        print('Recording ID:', recording_id)
        print('Transaction:', result['transaction_hash'])
        print('Block:', result['block_number'])
        print('Frame tampering detected during recording:', bool(tampered_frames))

    except Exception as exc:
        last_recording_error = f'Blockchain registration failed: {exc}'
        print(last_recording_error)

    save_recording()


def save_recording():
    try:
        with open(INPUT_SHA_LOG_FILE, 'w', encoding='utf-8') as file:
            json.dump(input_sha_log, file, indent=2)
        with open(OUTPUT_SHA_LOG_FILE, 'w', encoding='utf-8') as file:
            json.dump(output_sha_log, file, indent=2)
        print(f'Saved SHA logs for {frame_id} frames.')
    except Exception as exc:
        print(f'Error saving SHA logs: {exc}')


# =========================
# Status and blockchain endpoints
# =========================
@app.route('/get_sha_logs')
def get_sha_logs():
    latest_frame = max(input_sha_log.keys()) if input_sha_log else 0
    elapsed = time.time() - start_time if is_recording and start_time > 0 else 0

    return jsonify({
        'input_sha': input_sha_log.get(latest_frame, {}).get('sha256', '-'),
        'output_sha': output_sha_log.get(latest_frame, {}).get('sha256', '-'),
        'frame_count': len(input_sha_log),
        'tampered_frames': tampered_frames,
        'frame_tampered': bool(tampered_frames),
        'is_recording': is_recording,
        'elapsed_time': round(elapsed, 1),
        'last_error': last_recording_error
    })


@app.route('/verify_blockchain', methods=['GET'])
def verify_blockchain_endpoint():
    try:
        if not BLOCKCHAIN_RECORD_FILE.exists():
            return jsonify({
                'status': 'not_registered',
                'message': 'No blockchain record found. Complete a recording and ensure blockchain registration succeeds.'
            }), 404

        if not OUTPUT_VIDEO.exists():
            return jsonify({
                'status': 'missing',
                'message': 'Video file not found.'
            }), 404

        with open(BLOCKCHAIN_RECORD_FILE, 'r', encoding='utf-8') as record_file:
            data = json.load(record_file)

        current_hash = calculate_video_hash(OUTPUT_VIDEO)
        is_verified = verify_video(data['recording_id'], current_hash)

        return jsonify({
            'status': 'verified' if is_verified else 'tampered',
            'recording_id': data.get('recording_id'),
            'original_hash': data.get('video_hash'),
            'current_hash': current_hash,
            'transaction_hash': data.get('transaction_hash'),
            'block_number': data.get('block_number'),
            'frame_tampered': data.get('frame_tampered', False),
            'tampered_frames': data.get('tampered_frames', [])
        }), 200

    except Exception as exc:
        app.logger.exception('Blockchain verification failed')
        return jsonify({
            'status': 'error',
            'message': str(exc)
        }), 500


# =========================
# Download endpoints
# =========================
@app.route('/download_sha_input')
def download_sha_input():
    return Response(
        json.dumps(input_sha_log, indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': 'attachment;filename=input_sha.json'}
    )


@app.route('/download_sha_output')
def download_sha_output():
    return Response(
        json.dumps(output_sha_log, indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': 'attachment;filename=output_sha.json'}
    )


@app.route('/download_video')
def download_video():
    if OUTPUT_VIDEO.exists():
        return send_file(str(OUTPUT_VIDEO), as_attachment=True)
    return 'Video not available', 404


# =========================
# Run Flask server
# =========================
if __name__ == '__main__':
    port = DEFAULT_PORT
    while port < DEFAULT_PORT + 100:
        try:
            print(f'Starting SecureStream dashboard on http://0.0.0.0:{port}')
            app.run(host='0.0.0.0', port=port, threaded=True, use_reloader=False)
            break
        except OSError:
            port += 1

    if port >= DEFAULT_PORT + 100:
        raise RuntimeError('Could not find an available port between 5000 and 5099.')
