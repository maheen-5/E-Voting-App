import json
from pathlib import Path
from threading import Lock
BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / 'data'
DATA_DIR.mkdir(exist_ok=True)
VOTERS_FILE = DATA_DIR / 'voters.json'
VOTES_FILE = DATA_DIR / 'votes.json'
lock = Lock()
DEFAULT_VOTERS = {
    'VOTER001': {'name': 'Student Voter 1', 'has_requested_signature': False, 'has_cast_vote': False},
    'VOTER002': {'name': 'Student Voter 2', 'has_requested_signature': False, 'has_cast_vote': False},
    'VOTER003': {'name': 'Student Voter 3', 'has_requested_signature': False, 'has_cast_vote': False},
}
def _read_json(path, default):
    if not path.exists(): path.write_text(json.dumps(default, indent=2))
    return json.loads(path.read_text())
def _write_json(path, data): path.write_text(json.dumps(data, indent=2))
def get_voters():
    with lock: return _read_json(VOTERS_FILE, DEFAULT_VOTERS)
def save_voters(voters):
    with lock: _write_json(VOTERS_FILE, voters)
def get_votes():
    with lock: return _read_json(VOTES_FILE, [])
def save_votes(votes):
    with lock: _write_json(VOTES_FILE, votes)
def reset_store():
    with lock:
        _write_json(VOTERS_FILE, DEFAULT_VOTERS)
        _write_json(VOTES_FILE, [])
