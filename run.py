"""Launch the Doomsday Multiverse Protocol dashboard:  python run.py  ->  http://localhost:8000"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))

if __name__ == "__main__":
    if not (ROOT / "models" / "classifier.joblib").exists():
        print("Models not found - training on NSL-KDD first (about 40s)...")
        subprocess.check_call([sys.executable, str(ROOT / "ml" / "train.py")])
    import uvicorn
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"\n  DOOMSDAY // Multiverse Protocol  ->  http://localhost:{port}\n")
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, log_level="warning")
