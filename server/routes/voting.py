from flask import Blueprint, jsonify, request
from server.services import crypto_api
from server.store import get_voters, save_voters, get_votes, save_votes, reset_store
from collections import Counter

voting_bp = Blueprint('voting', __name__)

@voting_bp.post('/verify')
def verify_signature():
    data = request.get_json(force=True)
    message = data.get('message', '')
    signature = data.get('signature')
    if not message or signature is None:
        return jsonify({'valid': False, 'error': 'message and signature are required'}), 400
    return jsonify({'valid': crypto_api.verify(message, int(signature))})

@voting_bp.post('/cast')
def cast_vote():
    data = request.get_json(force=True)
    voter_id = data.get('voter_id', '').strip()
    candidate = data.get('candidate', '').strip()
    message = data.get('message', '').strip()
    signature = data.get('signature')
    if not voter_id or not candidate or not message or signature is None:
        return jsonify({'accepted': False, 'error': 'voter_id, candidate, message and signature are required'}), 400
    voters = get_voters()
    if voter_id not in voters:
        return jsonify({'accepted': False, 'error': 'voter is not registered'}), 403
    if voters[voter_id]['has_cast_vote']:
        return jsonify({'accepted': False, 'error': 'this voter has already voted'}), 409
    votes = get_votes()
    if any(str(v['signature']) == str(signature) for v in votes):
        return jsonify({'accepted': False, 'error': 'replay attack blocked: signature already used'}), 409
    if not crypto_api.verify(message, int(signature)):
        return jsonify({'accepted': False, 'error': 'invalid signature'}), 400
    message_hash = crypto_api.crypto.hash_message(message)
    votes.append({'candidate': candidate, 'message': message, 'signature': str(signature), 'message_hash': str(message_hash)})
    save_votes(votes)
    voters[voter_id]['has_cast_vote'] = True
    save_voters(voters)
    return jsonify({'accepted': True, 'status': 'vote accepted by verifier', 'stored_identity': False})

@voting_bp.get('/results')
def results():
    votes = get_votes()
    counts = Counter(v['candidate'] for v in votes)
    return jsonify({'total_votes': len(votes), 'counts': dict(counts), 'anonymous_ledger': votes})

@voting_bp.post('/reset')
def reset():
    reset_store()
    return jsonify({'status': 'demo reset complete'})

@voting_bp.get('/protocol')
def protocol():
    return jsonify({'protocol': crypto_api.get_protocol_info(), 'threat_model': crypto_api.get_threat_model()})
