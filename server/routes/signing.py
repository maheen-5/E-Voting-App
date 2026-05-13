from flask import Blueprint, jsonify, request
from server.services import crypto_api
from server.store import get_voters, save_voters

signing_bp = Blueprint('signing', __name__)

@signing_bp.get('/public-key')
def public_key():
    return jsonify({'public_key': crypto_api.get_public_key()})

@signing_bp.post('/blind')
def blind_vote():
    data = request.get_json(force=True)
    voter_id = data.get('voter_id', '').strip()
    candidate = data.get('candidate', '').strip()
    if not voter_id or not candidate:
        return jsonify({'accepted': False, 'error': 'voter_id and candidate are required'}), 400
    voters = get_voters()
    if voter_id not in voters:
        return jsonify({'accepted': False, 'error': 'voter is not registered'}), 403
    if voters[voter_id]['has_cast_vote']:
        return jsonify({'accepted': False, 'error': 'voter already cast a vote'}), 409
    message = f'Vote for {candidate}'
    result = crypto_api.blind(message)
    return jsonify({'accepted': True, 'message': message, 'candidate': candidate, 'message_hash': str(result['message_hash']), 'blinded_message': str(result['blinded_message']), 'blinding_factor': str(result['blinding_factor']), 'note': 'Only blinded_message is sent to the authority. The real vote and blinding factor stay with the voter.'})

@signing_bp.post('/sign')
def sign_blinded_vote():
    data = request.get_json(force=True)
    voter_id = data.get('voter_id', '').strip()
    blinded_message = data.get('blinded_message')
    if not voter_id or blinded_message is None:
        return jsonify({'accepted': False, 'error': 'voter_id and blinded_message are required'}), 400
    voters = get_voters()
    if voter_id not in voters:
        return jsonify({'accepted': False, 'error': 'voter is not registered'}), 403
    if voters[voter_id]['has_requested_signature']:
        return jsonify({'accepted': False, 'error': 'authority already signed for this voter'}), 409
    blind_signature = crypto_api.sign(int(blinded_message))
    voters[voter_id]['has_requested_signature'] = True
    save_voters(voters)
    return jsonify({'accepted': True, 'blind_signature': str(blind_signature), 'authority_view': {'can_see': ['voter eligibility', 'blinded message', 'blind signature'], 'cannot_see': ['candidate', 'original vote message', 'blinding factor']}})

@signing_bp.post('/unblind')
def unblind_signature():
    data = request.get_json(force=True)
    final_signature = crypto_api.unblind(int(data.get('blind_signature')), int(data.get('blinding_factor')))
    return jsonify({'accepted': True, 'signature': str(final_signature)})
