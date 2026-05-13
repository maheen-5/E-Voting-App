The application follows the system architecture:

1. Voter client selects a candidate.
2. Voter client blinds the vote locally.
3. Authority signs the blinded message only.
4. Voter client unblinds the blind signature locally.
5. Verifier validates the vote and signature.
6. Vote ledger stores the anonymous vote.
7. Duplicate checker blocks replay attacks.

## How to run

```bash
pip install -r requirements.txt
python app.py
```

Open this in the browser:

```text
http://127.0.0.1:5000
```

## API Endpoints

| Endpoint | Method | Purpose |
| `/api/public-key` | GET | Serves public key `(e, n)` |
| `/api/voters` | GET | Shows demo voter registry |
| `/api/register` | POST | Adds a demo voter |
| `/api/blind` | POST | Blinds selected vote locally through crypto module |
| `/api/sign` | POST | Authority signs blinded message |
| `/api/unblind` | POST | Unblinds blind signature |
| `/api/verify` | POST | Verifies final signature |
| `/api/cast` | POST | Casts anonymous vote |
| `/api/results` | GET | Shows anonymous tally |
| `/api/reset` | POST | Resets demo data |
| `/api/protocol` | GET | Returns protocol and threat model data |
