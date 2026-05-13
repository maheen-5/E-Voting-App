from flask import Blueprint, jsonify, request
from server.store import get_voters, save_voters

auth_bp = Blueprint('auth', __name__)

@auth_bp.get('/voters')
def voters():
    return jsonify({'voters': get_voters()})

@auth_bp.post('/register')
def register():
    data = request.get_json(force=True)
    voter_id = data.get('voter_id', '').strip()
    name = data.get('name', '').strip() or voter_id
    if not voter_id:
        return jsonify({'accepted': False, 'error': 'voter_id is required'}), 400
    voters = get_voters()
    if voter_id not in voters:
        voters[voter_id] = {'name': name, 'has_requested_signature': False, 'has_cast_vote': False}
        save_voters(voters)
    return jsonify({'accepted': True, 'voter_id': voter_id, 'voter': voters[voter_id]})
